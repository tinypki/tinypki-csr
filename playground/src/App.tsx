import {GithubOutlined} from "@ant-design/icons";
import {Button, Flex, Layout, Typography} from "antd";
import {useState} from "react";

import {version} from "../../package.json";
import {CertificateCard} from "./CertificateCard";
import {CSRCard, type Generated} from "./CSRCard";
import {PKCS12Card} from "./PKCS12Card";
import type {CSRSettings, PKCS12Settings} from "./settings.ts";
import {Snippets} from "./Snippets";
import {ThemeSwitch} from "./theme";

const REPOSITORY = "https://github.com/tinypki/tinypki-csr";

const Header = () => (
    <Flex justify="space-between" align="center" gap={12} wrap>
        <Flex align="center" gap={10}>
            <img src="./favicon.svg" alt="" width={28} height={28}/>
            <Typography.Text strong style={{fontSize: 18}}>tinypki-csr</Typography.Text>
            <Typography.Link type="secondary" href={`${REPOSITORY}/releases`} target="_blank" rel="noreferrer"
                             style={{fontSize: 12}}>v{version}</Typography.Link>
        </Flex>
        <Flex align="center" gap={12}>
            <Button type="text" size="small" icon={<GithubOutlined/>} href={REPOSITORY} target="_blank" rel="noreferrer">GitHub</Button>
            <ThemeSwitch/>
        </Flex>
    </Flex>
);

export function App() {
    const [csr, setCSR] = useState<CSRSettings>({
        commonName: "example.com",
        organization: "",
        subjectAltNames: [{id: 1, type: "dns", value: "example.com"}],
        keyAlgorithm: "ECDSA P-256",
        keyUsages: [],
        extendedKeyUsages: [],
    });
    const [pkcs12, setPKCS12] = useState<PKCS12Settings>({algorithm: "3des", friendlyName: "example.com"});
    const [generated, setGenerated] = useState<Generated | null>(null);
    const [certChainPEM, setCertChainPEM] = useState("");

    return (
        <Layout style={{minHeight: "100%"}}>
            <Flex vertical gap={24} style={{width: "min(1360px, 100% - 32px)", margin: "0 auto", padding: "28px 0 48px"}}>
                <Header/>
                <div>
                    <Typography.Title level={3} style={{margin: 0}}>Playground</Typography.Title>
                    <Typography.Paragraph type="secondary" style={{margin: "6px 0 0", maxWidth: 760}}>
                        Make a key and a CSR, and pack the issued certificate into a PKCS#12 file that can be imported into a browser or a
                        system. Everything happens in this browser, and nothing is sent anywhere.
                    </Typography.Paragraph>
                </div>
                <div className="columns">
                    <Flex vertical gap={20}>
                        <CSRCard settings={csr} onChange={setCSR} generated={generated} onGenerate={(next) => {
                            setGenerated(next);
                            // it was for the previous key
                            setCertChainPEM("");
                        }}/>
                        <CertificateCard generated={generated} certChainPEM={certChainPEM} onChange={setCertChainPEM}/>
                        <PKCS12Card settings={pkcs12} onChange={setPKCS12} generated={generated} certChainPEM={certChainPEM}/>
                    </Flex>
                    <Snippets csr={csr} pkcs12={pkcs12}/>
                </div>
                <Typography.Text type="secondary">
                    A part of <Typography.Link href="https://github.com/tinypki/tinypki" target="_blank"
                                               rel="noreferrer">TinyPKI</Typography.Link>.
                </Typography.Text>
            </Flex>
        </Layout>
    );
}
