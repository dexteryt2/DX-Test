package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// NginxRenderState captures the outcome of the most recent
// RenderSharedPortNginxConfig call so operators can inspect it
// without shell access to the container.
type NginxRenderState struct {
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	Stderr   string    `json:"stderr,omitempty"`
	RenderAt time.Time `json:"renderAt"`
}

var (
	renderMu       sync.Mutex
	lastRenderState NginxRenderState
)

// LastNginxRenderState returns the last render result (thread-safe).
func LastNginxRenderState() NginxRenderState {
	renderMu.Lock()
	defer renderMu.Unlock()
	return lastRenderState
}

const (
	nginxMainConf      = "/app/railway-nginx.conf"
	nginxStreamConf    = "/app/railway-shared-stream.conf"
	nginxHTTPConf      = "/app/railway-shared-http.conf"
	nginxTempDir       = "/tmp"
	nginxValidateConf  = "/tmp/railway-nginx-validate.conf"
	httpServerBasePort = 9098
)

// RenderSharedPortNginxConfig queries the database for all enabled shared-port
// inbounds and regenerates the nginx stream/http config files for SNI and
// Path-based routing. It validates the config with nginx -t before applying.
// This is best-effort: errors are logged but never propagated to callers
// that might roll back a database transaction.

// recordRenderState stores the outcome of the current render call.
// Must be called with renderMu held (via a deferred closure or direct call).
func recordRenderState(ok bool, errMsg, stderr string) {
	lastRenderState = NginxRenderState{
		OK:       ok,
		Error:    errMsg,
		Stderr:   stderr,
		RenderAt: time.Now(),
	}
}

func RenderSharedPortNginxConfig() error {
	renderMu.Lock()
	var renderErr string
	var renderStderr string
	defer func() {
		recordRenderState(renderErr == "", renderErr, renderStderr)
		renderMu.Unlock()
	}()

	db := database.GetDB()
	var inbounds []*model.Inbound
	if err := db.Where("shared_port = ? AND enable = ?", true, true).Find(&inbounds).Error; err != nil {
		renderErr = err.Error()
		return fmt.Errorf("query shared-port inbounds: %w", err)
	}

	// Group by public Port
	byPort := map[int][]*model.Inbound{}
	for _, ib := range inbounds {
		byPort[ib.Port] = append(byPort[ib.Port], ib)
	}

	// Sort ports for deterministic output
	ports := make([]int, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	// Generate configs
	streamContent := generateStreamConfig(byPort, ports)
	httpContent := generateHTTPConfig(byPort, ports)

	// Write to temp files
	streamTmp := filepath.Join(nginxTempDir, "railway-shared-stream.conf.tmp")
	httpTmp := filepath.Join(nginxTempDir, "railway-shared-http.conf.tmp")

	if err := os.WriteFile(streamTmp, []byte(streamContent), 0644); err != nil {
		renderErr = err.Error()
		return fmt.Errorf("write stream config temp: %w", err)
	}
	if err := os.WriteFile(httpTmp, []byte(httpContent), 0644); err != nil {
		renderErr = err.Error()
		return fmt.Errorf("write http config temp: %w", err)
	}

	// Create a minimal validation config that includes the temp generated files.
	// This avoids validating the entire railway-nginx.conf (which may reference
	// services not yet running during early boot).
	validateContent := fmt.Sprintf(`load_module /usr/lib/nginx/modules/ngx_stream_module.so;
worker_processes 1;
error_log /dev/stderr warn;
pid /tmp/nginx-validate.pid;

events {
    worker_connections 64;
}

http {
    include %s;
}

include %s;
`, httpTmp, streamTmp)

	if err := os.WriteFile(nginxValidateConf, []byte(validateContent), 0644); err != nil {
		renderErr = err.Error()
		return fmt.Errorf("write validate config temp: %w", err)
	}

	// Validate with nginx -t
	cmd := exec.Command("nginx", "-t", "-c", nginxValidateConf)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		logger.Warning("nginx -t failed for shared-port config: ", stderr.String())
		os.Remove(streamTmp)
		os.Remove(httpTmp)
		os.Remove(nginxValidateConf)
		renderErr = fmt.Sprintf("nginx -t: %s", stderr.String())
		renderStderr = stderr.String()
		return fmt.Errorf("nginx -t failed: %w: %s", err, stderr.String())
	}

	// Validation succeeded — atomically move temp files to live paths
	if err := os.Rename(streamTmp, nginxStreamConf); err != nil {
		renderErr = err.Error()
		return fmt.Errorf("move stream config to live: %w", err)
	}
	if err := os.Rename(httpTmp, nginxHTTPConf); err != nil {
		renderErr = err.Error()
		return fmt.Errorf("move http config to live: %w", err)
	}

	// Reload nginx to pick up the new config
	reloadCmd := exec.Command("nginx", "-s", "reload", "-c", nginxMainConf)
	var reloadStderr strings.Builder
	reloadCmd.Stderr = &reloadStderr
	if err := reloadCmd.Run(); err != nil {
		logger.Warning("nginx -s reload failed: ", reloadStderr.String())
		os.Remove(nginxValidateConf)
		renderErr = fmt.Sprintf("nginx -s reload: %s", reloadStderr.String())
		renderStderr = reloadStderr.String()
		return fmt.Errorf("nginx -s reload failed: %w: %s", err, reloadStderr.String())
	}

	os.Remove(nginxValidateConf)
	return nil
}

// EnsureSharedPortConfFiles creates empty config files if they do not yet
// exist, so nginx can start before the renderer has run.
func EnsureSharedPortConfFiles() {
	for _, path := range []string{nginxStreamConf, nginxHTTPConf} {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			_ = os.WriteFile(path, []byte("# Auto-generated by x-ui. Pending first render.\n"), 0644)
		}
	}
}

// generateStreamConfig produces the nginx stream{} block for SNI-based routing.
//
// ssl_preread can only tell "TLS ClientHello present" vs "not present" — it
// cannot parse HTTP. Non-TLS connections are always handed off to the internal
// http layer (the default upstream) for path-based routing.
func generateStreamConfig(byPort map[int][]*model.Inbound, ports []int) string {
	if len(ports) == 0 {
		return "# Auto-generated by x-ui. No shared-port inbounds configured.\n"
	}

	var sb strings.Builder
	sb.WriteString("# Auto-generated by x-ui. Do not edit manually.\n")
	sb.WriteString("# Contains the stream block for shared-port inbounds.\n")
	sb.WriteString("#\n")
	sb.WriteString("# ssl_preread can only detect 'TLS ClientHello present' vs 'not present'.\n")
	sb.WriteString("# It cannot parse HTTP, so non-TLS connections are always handed off\n")
	sb.WriteString("# to the internal http layer for path-based routing.\n\n")
	sb.WriteString("stream {\n")

	for i, port := range ports {
		inbounds := byPort[port]
		httpPort := httpServerBasePort + i

		// Separate SNI and Path inbounds
		var sniEntries []string
		hasPathInbounds := false
		for _, ib := range inbounds {
			kind, value := inboundRoutingIdentifier(ib.Protocol, ib.StreamSettings, ib.Settings)
			if kind == "SNI" && value != "" {
				sniEntries = append(sniEntries, fmt.Sprintf("        %s  127.0.0.1:%d;", value, ib.ListenPort))
			} else if kind == "Path" && value != "" {
				hasPathInbounds = true
			}
		}

		sb.WriteString(fmt.Sprintf("    # SNI-based routing for shared port %d\n", port))
		sb.WriteString(fmt.Sprintf("    map $ssl_preread_server_name $sni_upstream_p%d {\n", port))
		for _, entry := range sniEntries {
			sb.WriteString(entry + "\n")
		}
		if hasPathInbounds {
			sb.WriteString(fmt.Sprintf("        default  127.0.0.1:%d;\n", httpPort))
		} else {
			// No path inbounds — reject non-TLS connections (502 from non-existent upstream)
			sb.WriteString("        default  127.0.0.1:1;\n")
		}
		sb.WriteString("    }\n\n")

		sb.WriteString("    server {\n")
		sb.WriteString(fmt.Sprintf("        listen %d;\n", port))
		sb.WriteString("        ssl_preread on;\n")
		sb.WriteString(fmt.Sprintf("        proxy_pass $sni_upstream_p%d;\n", port))
		sb.WriteString("    }\n\n")
	}

	sb.WriteString("}\n")
	return sb.String()
}

type pathRoute struct {
	path     string
	upstream string
}

// generateHTTPConfig produces the internal http server blocks for path-based
// routing of none-security xhttp/ws/httpupgrade inbounds.
func generateHTTPConfig(byPort map[int][]*model.Inbound, ports []int) string {
	if len(ports) == 0 {
		return "# Auto-generated by x-ui. No shared-port inbounds configured.\n"
	}

	var sb strings.Builder
	sb.WriteString("# Auto-generated by x-ui. Do not edit manually.\n")
	sb.WriteString("# Path-based routing for shared-port inbounds.\n\n")

	for i, port := range ports {
		inbounds := byPort[port]
		httpPort := httpServerBasePort + i

		// Collect Path inbounds
		var pathRoutes []pathRoute
		for _, ib := range inbounds {
			kind, value := inboundRoutingIdentifier(ib.Protocol, ib.StreamSettings, ib.Settings)
			if kind == "Path" && value != "" {
				path := value
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
				pathRoutes = append(pathRoutes, pathRoute{
					path:     path,
					upstream: fmt.Sprintf("127.0.0.1:%d", ib.ListenPort),
				})
			}
		}

		if len(pathRoutes) == 0 {
			continue
		}

		sb.WriteString(fmt.Sprintf("# Path-based routing for shared port %d\n", port))
		sb.WriteString(fmt.Sprintf("map $uri $path_upstream_p%d {\n", port))
		for _, pr := range pathRoutes {
			sb.WriteString(fmt.Sprintf("    %s  %s;\n", pr.path, pr.upstream))
		}
		sb.WriteString(fmt.Sprintf("    default  %s;\n", pathRoutes[0].upstream))
		sb.WriteString("}\n\n")

		sb.WriteString("server {\n")
		sb.WriteString(fmt.Sprintf("    listen 127.0.0.1:%d;\n", httpPort))
		sb.WriteString("    access_log off;\n")
		sb.WriteString("\n")
		sb.WriteString("    location / {\n")
		sb.WriteString(fmt.Sprintf("        proxy_pass http://$path_upstream_p%d;\n", port))
		sb.WriteString("        proxy_http_version 1.1;\n")
		sb.WriteString("        proxy_set_header Host $host;\n")
		sb.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		sb.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		sb.WriteString("    }\n")
		sb.WriteString("}\n\n")
	}

	return sb.String()
}
