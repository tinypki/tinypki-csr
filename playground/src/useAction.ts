import {useState} from "react";

/** Runs what a button does, and keeps its error for showing. */
export function useAction(action: () => Promise<void>) {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const run = async () => {
        setBusy(true);
        setError(null);

        try {
            await action();
        } catch (e) {
            console.error(e);
            setError(e instanceof Error && e.message ? e.message : String(e));
        } finally {
            setBusy(false);
        }
    };

    return {busy, error, run};
}
