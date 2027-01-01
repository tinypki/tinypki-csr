/** The same look as the TinyPKI panel: https://github.com/tinypki/tinypki/blob/master/frontend/src/theme.tsx */
import {DesktopOutlined, MoonOutlined, SunOutlined} from "@ant-design/icons";
import {App as AntApp, ConfigProvider, Segmented, theme as antTheme, type ThemeConfig} from "antd";
import {createContext, type ReactNode, useContext, useEffect, useMemo, useState} from "react";

type ThemeMode = "system" | "light" | "dark";

const STORAGE_KEY = "tinypki-csr-theme";
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

const ThemeContext = createContext<{ mode: ThemeMode; dark: boolean; setMode: (mode: ThemeMode) => void }>({
    mode: "system",
    dark: false,
    setMode: () => undefined,
});

export const useThemeMode = () => useContext(ThemeContext);

// the storage can be turned off in the browser; then the choice lasts until the page is closed
function storedMode(): ThemeMode {
    try {
        const value = localStorage.getItem(STORAGE_KEY);
        return value === "light" || value === "dark" ? value : "system";
    } catch {
        return "system";
    }
}

function storeMode(mode: ThemeMode) {
    try {
        localStorage.setItem(STORAGE_KEY, mode);
    } catch {
        // see storedMode
    }
}

export function ThemeProvider({children}: { children: ReactNode }) {
    const [mode, setMode] = useState(storedMode);
    const [systemDark, setSystemDark] = useState(darkQuery.matches);

    useEffect(() => {
        const update = () => setSystemDark(darkQuery.matches);
        darkQuery.addEventListener("change", update);
        return () => darkQuery.removeEventListener("change", update);
    }, []);

    const dark = mode === "dark" || (mode === "system" && systemDark);

    useEffect(() => {
        storeMode(mode);
        document.documentElement.style.colorScheme = dark ? "dark" : "light";
    }, [mode, dark]);

    const config = useMemo<ThemeConfig>(() => ({
        algorithm: dark ? antTheme.darkAlgorithm : antTheme.defaultAlgorithm,
        token: {
            colorPrimary: dark ? "#14a89a" : "#0f766e",
            colorLink: dark ? "#3ddbc9" : "#0f766e",
            colorInfo: dark ? "#3b82c4" : "#2563a8",
            borderRadius: 6,
        },
        components: {
            Layout: {bodyBg: dark ? "#0c0c0c" : "#f5f7f7"},
        },
    }), [dark]);

    const context = useMemo(() => ({mode, dark, setMode}), [mode, dark]);

    return (
        <ThemeContext value={context}>
            <ConfigProvider theme={config}>
                <AntApp style={{height: "100%"}}>{children}</AntApp>
            </ConfigProvider>
        </ThemeContext>
    );
}

export function ThemeSwitch() {
    const {mode, setMode} = useThemeMode();

    return (
        <Segmented<ThemeMode>
            size="small"
            aria-label="Color theme"
            value={mode}
            onChange={setMode}
            options={[
                {value: "system", icon: <DesktopOutlined/>, title: "Follow the system"},
                {value: "light", icon: <SunOutlined/>, title: "Light"},
                {value: "dark", icon: <MoonOutlined/>, title: "Dark"},
            ]}
        />
    );
}
