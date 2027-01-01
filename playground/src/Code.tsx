import {CopyOutlined, DownloadOutlined} from "@ant-design/icons";
import {App, Button, Flex, theme} from "antd";
import {Highlight, themes} from "prism-react-renderer";

import {useThemeMode} from "./theme";

function useCodeStyle() {
    const {token} = theme.useToken();

    return {
        background: token.colorFillQuaternary,
        border: `1px solid ${token.colorBorderSecondary}`,
        borderRadius: token.borderRadius,
    };
}

function download(content: string, name: string) {
    const url = URL.createObjectURL(new Blob([content], {type: "application/octet-stream"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    // the download has to start before the URL goes away
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export function CopyButton({text}: { text: string }) {
    const {message} = App.useApp();

    const copy = async () => {
        try {
            await navigator.clipboard.writeText(text);
            message.success("Copied");
        } catch {
            message.error("The browser didn't allow copying");
        }
    };

    return <Button size="small" icon={<CopyOutlined/>} onClick={copy}>Copy</Button>;
}

/** Colored code of a program */
export function Snippet({code, language}: { code: string; language: "javascript" | "markup" }) {
    const style = useCodeStyle();
    const {dark} = useThemeMode();

    return (
        <Highlight code={code.trimEnd()} language={language} theme={dark ? themes.vsDark : themes.vsLight}>
            {({tokens, getLineProps, getTokenProps}) => (
                <pre className="code" style={style} tabIndex={0}>
                    {tokens.map((line, i) => (
                        <div key={i} {...getLineProps({line})}>
                            {line.map((part, n) => <span key={n} {...getTokenProps({token: part})}/>)}
                        </div>
                    ))}
                </pre>
            )}
        </Highlight>
    );
}

/** PEM or Base64, with a name for the file if it can be downloaded */
export function Output({text, fileName}: { text: string; fileName?: string }) {
    const style = useCodeStyle();

    return (
        <Flex vertical gap={8}>
            <pre className="code" style={{...style, maxHeight: 220}} tabIndex={0}>{text}</pre>
            <Flex gap={8} wrap>
                <CopyButton text={text}/>
                {fileName && (
                    <Button size="small" icon={<DownloadOutlined/>} onClick={() => download(text, fileName)}>
                        Download {fileName}
                    </Button>
                )}
            </Flex>
        </Flex>
    );
}
