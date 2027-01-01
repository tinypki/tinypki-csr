import {Card, Flex, Segmented, Tabs, Typography} from "antd";
import {useState} from "react";

import {CopyButton, Snippet} from "./Code";
import type {CSRSettings, PKCS12Settings} from "./settings.ts";
import {type Format, type Part, snippet} from "./snippets.ts";

const PARTS: { key: Part; label: string }[] = [
    {key: "all", label: "Everything"},
    {key: "csr", label: "Key and CSR"},
    {key: "pkcs12", label: "PKCS#12 file"},
];

export function Snippets({csr, pkcs12}: { csr: CSRSettings; pkcs12: PKCS12Settings }) {
    const [format, setFormat] = useState<Format>("npm");
    const [part, setPart] = useState<Part>("all");

    const code = snippet(part, format, csr, pkcs12);

    return (
        <Card className="snippets" title="Code" extra={(
            <Segmented<Format> aria-label="Format of the library" value={format} onChange={setFormat} options={[
                {value: "npm", label: "npm package"},
                {value: "script", label: "Single file"},
            ]}/>
        )}>
            <Flex vertical gap={12}>
                <Typography.Text type="secondary">
                    {format === "npm"
                        ? <>Install it with <Typography.Text code copyable>npm install @tinypki/tinypki-csr</Typography.Text>.</>
                        : <>
                            Download <Typography.Link href="https://github.com/tinypki/tinypki-csr/releases/latest" target="_blank"
                                                      rel="noreferrer">tinypki-csr.js</Typography.Link> and serve it with your page.
                        </>}
                    {" "}The code follows the settings in the forms. <Typography.Text code>/api/sign</Typography.Text> stands for your
                    own server.
                </Typography.Text>
                <Tabs size="small" activeKey={part} onChange={(key) => setPart(key as Part)} items={PARTS}
                      tabBarStyle={{marginBottom: 0}} tabBarExtraContent={<CopyButton text={code}/>}/>
                <Snippet code={code} language={format === "script" && part === "all" ? "markup" : "javascript"}/>
            </Flex>
        </Card>
    );
}
