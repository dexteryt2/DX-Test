import { useTranslation } from 'react-i18next';
import { Button, Form, Input, Space, Switch } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';

import { HeaderMapEditor } from '@/components/form';
import { RandomUtil } from '@/utils';

export default function HttpUpgradeForm() {
  const { t } = useTranslation();
  const form = Form.useFormInstance();
  const security = Form.useWatch(['streamSettings', 'security'], form) ?? 'none';
  return (
    <>
      <Form.Item
        name={['streamSettings', 'httpupgradeSettings', 'acceptProxyProtocol']}
        label={t('pages.inbounds.form.proxyProtocol')}
        valuePropName="checked"
      >
        <Switch />
      </Form.Item>
      <Form.Item
        name={['streamSettings', 'httpupgradeSettings', 'host']}
        label={t('host')}
      >
        <Input />
      </Form.Item>
      <Form.Item label={t('path')}>
        {security === 'none' ? (
          <Space.Compact block>
            <Form.Item name={['streamSettings', 'httpupgradeSettings', 'path']} noStyle>
              <Input style={{ width: 'calc(100% - 32px)' }} />
            </Form.Item>
            <Button icon={<ReloadOutlined />} onClick={() => form.setFieldValue(['streamSettings', 'httpupgradeSettings', 'path'], RandomUtil.randomPath())} />
          </Space.Compact>
        ) : (
          <Form.Item name={['streamSettings', 'httpupgradeSettings', 'path']} noStyle>
            <Input />
          </Form.Item>
        )}
      </Form.Item>
      <Form.Item
        label={t('pages.inbounds.form.headers')}
        name={['streamSettings', 'httpupgradeSettings', 'headers']}
      >
        <HeaderMapEditor mode="v1" />
      </Form.Item>
    </>
  );
}
