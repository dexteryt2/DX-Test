import { useTranslation } from 'react-i18next';
import { Button, Form, Input, InputNumber, Space, Switch } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';

import { HeaderMapEditor } from '@/components/form';
import { RandomUtil } from '@/utils';

export default function WsForm() {
  const { t } = useTranslation();
  const form = Form.useFormInstance();
  const security = Form.useWatch(['streamSettings', 'security'], form) ?? 'none';
  return (
    <>
      <Form.Item
        name={['streamSettings', 'wsSettings', 'acceptProxyProtocol']}
        label={t('pages.inbounds.form.proxyProtocol')}
        valuePropName="checked"
      >
        <Switch />
      </Form.Item>
      <Form.Item name={['streamSettings', 'wsSettings', 'host']} label={t('host')}>
        <Input />
      </Form.Item>
      <Form.Item label={t('path')}>
        {security === 'none' ? (
          <Space.Compact block>
            <Form.Item name={['streamSettings', 'wsSettings', 'path']} noStyle>
              <Input style={{ width: 'calc(100% - 32px)' }} />
            </Form.Item>
            <Button icon={<ReloadOutlined />} onClick={() => form.setFieldValue(['streamSettings', 'wsSettings', 'path'], RandomUtil.randomPath())} />
          </Space.Compact>
        ) : (
          <Form.Item name={['streamSettings', 'wsSettings', 'path']} noStyle>
            <Input />
          </Form.Item>
        )}
      </Form.Item>
      <Form.Item
        name={['streamSettings', 'wsSettings', 'heartbeatPeriod']}
        label={t('pages.inbounds.form.heartbeatPeriod')}
      >
        <InputNumber min={0} />
      </Form.Item>
      <Form.Item
        label={t('pages.inbounds.form.headers')}
        name={['streamSettings', 'wsSettings', 'headers']}
      >
        <HeaderMapEditor mode="v1" />
      </Form.Item>
    </>
  );
}
