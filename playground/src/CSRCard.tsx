import {DeleteOutlined, KeyOutlined, PlusOutlined} from "@ant-design/icons";
import {exportKeyDERB64, type ExtendedKeyUsage, generateCSR, type KeyPairAlgorithm, type KeyUsage} from "@tinypki/tinypki-csr";
import {Alert, Button, Card, Collapse, Flex, Form, Input, Select, Tabs, Typography} from "antd";

import {Output} from "./Code";
import {csrOptions, type CSRSettings, KEY_ALGORITHMS, SAN_EXAMPLES, SAN_TYPES, type SanType} from "./settings.ts";
import {useAction} from "./useAction";

export interface Generated {
    /** What it was made with; the form could have changed since */
    settings: CSRSettings;
    algorithm: KeyPairAlgorithm;
    keys: CryptoKeyPair;
    privKeyDERB64: string;
    csrPEM: string;
}

const option = (value: string) => ({value, label: value});

const COMMON = ["ECDSA P-256", "RSA 2048", "RSA 4096"];
const isPostQuantum = (name: string) => name.startsWith("ML-DSA");

const ALGORITHM_OPTIONS = [
    {label: "Most common", options: COMMON.map(option)},
    {label: "Other", options: Object.keys(KEY_ALGORITHMS).filter((o) => !COMMON.includes(o) && !isPostQuantum(o)).map(option)},
    {label: "Post-quantum, only in some browsers", options: Object.keys(KEY_ALGORITHMS).filter(isPostQuantum).map(option)},
];

const KEY_USAGES: KeyUsage[] = [
    "digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign",
    "encipherOnly", "decipherOnly",
];
const EXTENDED_KEY_USAGES: ExtendedKeyUsage[] = [
    "clientAuth", "serverAuth", "emailProtection", "codeSigning", "timeStamping", "OCSPSigning",
];

async function generateKeys(algorithm: KeyPairAlgorithm): Promise<CryptoKeyPair> {
    if (!window.crypto?.subtle) {
        throw new Error("The Web Crypto API isn't available. Browsers only have it on pages opened over HTTPS, or from localhost.");
    }

    try {
        return await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]) as CryptoKeyPair;
    } catch (e) {
        if ((e as Error).name === "NotSupportedError") {
            throw new Error(`This browser can't generate ${algorithm.name} keys. Choose another algorithm.`);
        }

        throw e;
    }
}

interface CSRCardProps {
    settings: CSRSettings;
    onChange: (settings: CSRSettings) => void;
    generated: Generated | null;
    onGenerate: (generated: Generated) => void;
}

export function CSRCard({settings, onChange, generated, onGenerate}: CSRCardProps) {
    const change = (changes: Partial<CSRSettings>) => onChange({...settings, ...changes});
    const names = settings.subjectAltNames;
    const changeName = (id: number, changes: Partial<(typeof names)[number]>) =>
        change({subjectAltNames: names.map((name) => name.id === id ? {...name, ...changes} : name)});

    const {busy, error, run} = useAction(async () => {
        const algorithm = KEY_ALGORITHMS[settings.keyAlgorithm];
        const keys = await generateKeys(algorithm);
        const csrPEM = await generateCSR({keys, algorithm, ...csrOptions(settings)});
        onGenerate({settings, algorithm, keys, csrPEM, privKeyDERB64: await exportKeyDERB64(keys.privateKey)});
    });

    return (
        <Card title="1. Key and CSR">
            <Form layout="vertical" onFinish={run}>
                <div className="form-row">
                    <Form.Item label="Common name (CN)" htmlFor="common-name">
                        <Input id="common-name" autoComplete="off" value={settings.commonName}
                               onChange={(e) => change({commonName: e.target.value})}/>
                    </Form.Item>
                    <Form.Item label="Organization (O)" htmlFor="organization">
                        <Input id="organization" autoComplete="off" placeholder="Optional" value={settings.organization}
                               onChange={(e) => change({organization: e.target.value})}/>
                    </Form.Item>
                </div>
                <Form.Item label="Alternative names">
                    <Flex vertical gap={8} align="stretch">
                        {names.map(({id, type, value}) => (
                            <Flex key={id} gap={8}>
                                <Select<SanType> aria-label="Type" style={{width: 96, flexShrink: 0}} value={type}
                                                 onChange={(next) => changeName(id, {type: next})}
                                                 options={SAN_TYPES.map((o) => ({value: o, label: o}))}/>
                                <Input aria-label="Alternative name" autoComplete="off" placeholder={SAN_EXAMPLES[type]}
                                       value={value} onChange={(e) => changeName(id, {value: e.target.value})}/>
                                <Button type="text" icon={<DeleteOutlined/>} aria-label="Remove the name"
                                        onClick={() => change({subjectAltNames: names.filter((name) => name.id !== id)})}/>
                            </Flex>
                        ))}
                        <Button type="dashed" icon={<PlusOutlined/>} style={{alignSelf: "flex-start"}}
                                onClick={() => change({
                                    subjectAltNames: [
                                        ...names, {id: Math.max(0, ...names.map(({id}) => id)) + 1, type: "dns", value: ""},
                                    ],
                                })}>Add a name</Button>
                    </Flex>
                </Form.Item>
                <Form.Item label="Key algorithm" htmlFor="key-algorithm">
                    <Select id="key-algorithm" value={settings.keyAlgorithm} options={ALGORITHM_OPTIONS} listHeight={360}
                            onChange={(keyAlgorithm) => change({keyAlgorithm})}/>
                </Form.Item>
                <Collapse ghost size="small" style={{margin: "0 -12px 16px"}} items={[{
                    key: "usages", label: "Key usages", children: (
                        <>
                            <Form.Item label="Key usages" htmlFor="key-usages"
                                       extra="By default digitalSignature, and for RSA keys also keyEncipherment.">
                                <Select<KeyUsage[]> id="key-usages" mode="multiple" allowClear placeholder="Default"
                                                    value={settings.keyUsages} onChange={(keyUsages) => change({keyUsages})}
                                                    options={KEY_USAGES.map(option)}/>
                            </Form.Item>
                            <Form.Item label="Extended key usages" htmlFor="extended-key-usages" style={{marginBottom: 0}}
                                       extra="By default none. Other ones can be entered as object identifiers.">
                                <Select<ExtendedKeyUsage[]> id="extended-key-usages" mode="tags" allowClear placeholder="None"
                                                            value={settings.extendedKeyUsages}
                                                            onChange={(extendedKeyUsages) => change({extendedKeyUsages})}
                                                            options={EXTENDED_KEY_USAGES.map(option)}/>
                            </Form.Item>
                        </>
                    ),
                }]}/>
                <Flex vertical gap={16}>
                    <Button type="primary" htmlType="submit" icon={<KeyOutlined/>} loading={busy} style={{alignSelf: "flex-start"}}>
                        Generate a key and a CSR
                    </Button>
                    {error && <Alert type="error" showIcon title={error}/>}
                    {generated && generated.settings !== settings && (
                        <Alert type="warning" showIcon title="The settings have changed since this CSR was generated"/>
                    )}
                    {generated && (
                        <Tabs size="small" items={[
                            {
                                key: "csr", label: "CSR",
                                children: <Output text={generated.csrPEM} fileName="request.csr"/>,
                            },
                            {
                                key: "key", label: "Private key",
                                children: (
                                    <Flex vertical gap={8}>
                                        <Typography.Text type="secondary">
                                            PKCS#8 in Base64, not encrypted. It's only shown here to explain how the library works: an
                                            application shouldn't show, send or store it.
                                        </Typography.Text>
                                        <Output text={generated.privKeyDERB64}/>
                                    </Flex>
                                ),
                            },
                        ]}/>
                    )}
                </Flex>
            </Form>
        </Card>
    );
}
