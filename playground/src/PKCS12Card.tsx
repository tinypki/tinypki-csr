import {DownloadOutlined, ReloadOutlined} from "@ant-design/icons";
import {base64ToBuffer, generatePKCS12, savePKCS12BufferAsFile} from "@tinypki/tinypki-csr";
import {Alert, Button, Card, Flex, Form, Input, Select, Space} from "antd";
import {useState} from "react";

import type {Generated} from "./CSRCard";
import {minPasswordLength, type PKCS12Algorithm, pkcs12Options, type PKCS12Settings} from "./settings.ts";
import {useAction} from "./useAction";

const ALGORITHMS: { value: PKCS12Algorithm; label: string }[] = [
    {value: "3des", label: "3DES (best compatibility)"},
    {value: "aes128", label: "AES-128"},
    {value: "aes192", label: "AES-192"},
    {value: "aes256", label: "AES-256 (strongest)"},
];

function randomPassword(): string {
    const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
    let result = "";

    while (result.length < 16) {
        const [byte] = crypto.getRandomValues(new Uint8Array(1));

        // 252 = floor(256/36)*36, discard values that cause bias
        if (byte < 252) {
            result += chars[byte % 36];
        }
    }

    return result;
}

interface PKCS12CardProps {
    settings: PKCS12Settings;
    onChange: (settings: PKCS12Settings) => void;
    generated: Generated | null;
    certChainPEM: string;
}

export function PKCS12Card({settings, onChange, generated, certChainPEM}: PKCS12CardProps) {
    const [password, setPassword] = useState(randomPassword);
    const ready = generated !== null && certChainPEM.trim() !== "";
    const tooShort = password.length < minPasswordLength(settings.algorithm);

    const {busy, error, run} = useAction(async () => {
        const {algorithm, privKeyDERB64} = generated!;
        const pkcs12B64 = await generatePKCS12({
            algorithm, certChainPEM, privKeyDERB64, pkcs12Password: password, ...pkcs12Options(settings),
        });
        savePKCS12BufferAsFile({buffer: base64ToBuffer(pkcs12B64), targetName: "certificate.p12"});
    });

    return (
        <Card title="3. PKCS#12 file">
            <Form layout="vertical" onFinish={run}>
                <Form.Item label="Encryption" htmlFor="encryption"
                           extra="Many systems still can't import files encrypted with AES. The file is made on the device that it's going
                               to be imported on, so 3DES with a strong password is good enough.">
                    <Select<PKCS12Algorithm> id="encryption" value={settings.algorithm} options={ALGORITHMS}
                                             onChange={(algorithm) => onChange({...settings, algorithm})}/>
                </Form.Item>
                <div className="form-row">
                    <Form.Item label="Password" htmlFor="password" validateStatus={tooShort ? "error" : undefined}
                               extra={`At least ${minPasswordLength(settings.algorithm)} characters.`}>
                        <Space.Compact block>
                            <Input id="password" className="mono" autoComplete="off" spellCheck={false} value={password}
                                   onChange={(e) => setPassword(e.target.value)}/>
                            <Button icon={<ReloadOutlined/>} aria-label="Generate another password" title="Generate another password"
                                    onClick={() => setPassword(randomPassword())}/>
                        </Space.Compact>
                    </Form.Item>
                    <Form.Item label="Friendly name" htmlFor="friendly-name" extra="What systems list the certificate as.">
                        <Input id="friendly-name" autoComplete="off" placeholder="Optional" value={settings.friendlyName}
                               onChange={(e) => onChange({...settings, friendlyName: e.target.value})}/>
                    </Form.Item>
                </div>
                <Flex vertical gap={16}>
                    <Button type="primary" htmlType="submit" icon={<DownloadOutlined/>} loading={busy} disabled={!ready || tooShort}
                            style={{alignSelf: "flex-start"}}>
                        Generate and download
                    </Button>
                    {error && <Alert type="error" showIcon title={error}/>}
                </Flex>
            </Form>
        </Card>
    );
}
