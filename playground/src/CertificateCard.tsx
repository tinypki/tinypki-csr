import {SafetyCertificateOutlined} from "@ant-design/icons";
import {generateSelfSignedCert} from "@tinypki/tinypki-csr";
import {Alert, Button, Card, Flex, Input, Typography} from "antd";

import type {Generated} from "./CSRCard";
import {useAction} from "./useAction";

interface CertificateCardProps {
    generated: Generated | null;
    certChainPEM: string;
    onChange: (certChainPEM: string) => void;
}

export function CertificateCard({generated, certChainPEM, onChange}: CertificateCardProps) {
    const {busy, error, run} = useAction(async () => {
        const {keys, algorithm} = generated!;
        onChange(await generateSelfSignedCert({keys, algorithm}));
    });

    return (
        <Card title="2. Certificate">
            <Flex vertical gap={12}>
                <Typography.Text type="secondary">
                    Have the CSR signed by your CA and paste the certificate, followed by the intermediate CA if there is one. With Step CA
                    it's <Typography.Text code>step ca sign request.csr certificate.crt</Typography.Text>. Without a CA, continue with a
                    self-signed certificate, which doesn't have the names from the CSR and is only good for trying out the next step.
                </Typography.Text>
                <Input.TextArea className="mono" aria-label="Certificate chain (PEM)" rows={6} spellCheck={false} disabled={!generated}
                                placeholder={generated ? "-----BEGIN CERTIFICATE-----" : "Generate a CSR first"} value={certChainPEM}
                                style={{fontSize: 12.5}} onChange={(e) => onChange(e.target.value)}/>
                <Button icon={<SafetyCertificateOutlined/>} disabled={!generated} loading={busy} onClick={run}
                        style={{alignSelf: "flex-start"}}>
                    Use a self-signed certificate
                </Button>
                {error && <Alert type="error" showIcon title={error}/>}
            </Flex>
        </Card>
    );
}
