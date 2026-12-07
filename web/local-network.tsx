import { useEffect, useState } from "react";
import {
  detectLocalClash,
  fetchLocalNetwork,
  saveLocalNetwork,
  type DetectedLocalProxyView,
  type LocalNetworkSettingsView,
} from "./api.ts";
import { useTranslation } from "./i18n.tsx";

export function LocalNetworkPanel({
  onChanged,
}: {
  onChanged?: (settings: LocalNetworkSettingsView) => void;
}) {
  const { t } = useTranslation();
  const [localClashUrl, setLocalClashUrl] = useState("http://127.0.0.1:7897");
  const [localClashDirty, setLocalClashDirty] = useState(false);
  const [routeNodesViaMihomo, setRouteNodesViaMihomo] = useState(true);
  const [clashTunRules, setClashTunRules] = useState("");
  const [clashVergeScript, setClashVergeScript] = useState("");
  const [ruleFormat, setRuleFormat] = useState<"yaml" | "verge-js">("yaml");
  const [detected, setDetected] = useState<DetectedLocalProxyView[]>([]);
  const [busy, setBusy] = useState<"load" | "save" | "detect" | null>("load");
  const [err, setErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedFormat, setCopiedFormat] = useState<"yaml" | "verge-js" | null>(null);

  useEffect(() => {
    fetchLocalNetwork()
      .then((res) => {
        setLocalClashUrl(res.settings.localClashUrl);
        setLocalClashDirty(false);
        setRouteNodesViaMihomo(res.settings.routeNodesViaMihomo);
        setClashTunRules(res.clashTunRules);
        setClashVergeScript(res.clashVergeScript);
        onChanged?.(res.settings);
      })
      .catch((error) => setErr(error instanceof Error ? error.message : String(error)))
      .finally(() => setBusy(null));
  }, []);

  const handleSave = async () => {
    setBusy("save");
    setErr(null);
    setNotice(null);
    try {
      const res = await saveLocalNetwork({
        ...(localClashDirty ? { localClashUrl } : {}),
        routeNodesViaMihomo,
      });
      setLocalClashUrl(res.settings.localClashUrl);
      setLocalClashDirty(false);
      setRouteNodesViaMihomo(res.settings.routeNodesViaMihomo);
      setClashTunRules(res.clashTunRules);
      setClashVergeScript(res.clashVergeScript);
      onChanged?.(res.settings);
      setNotice(t("Local network settings saved."));
    } catch (error) {
      setErr(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(null);
    }
  };

  const handleDetect = async () => {
    setBusy("detect");
    setErr(null);
    setNotice(null);
    try {
      const found = await detectLocalClash();
      setDetected(found);
      if (found.length > 0) {
        setLocalClashUrl(found[0]!.url);
        setLocalClashDirty(true);
        setNotice(t("Detected {count} local proxy port(s).", { count: found.length }));
      } else {
        setNotice(t("No common local Clash / v2rayN ports were detected on 127.0.0.1."));
      }
    } catch (error) {
      setErr(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="settings-card">
      <header><h2>{t("Local Clash & TUN routing")}</h2></header>
      <div className="card-body">
        <p>{t("Profiles support 3 modes: Direct (bypasses system proxy), Local Clash (uses the address below), and Proxy Node (independent Mihomo / chained node bypassing Clash TUN).")}</p>
        <div className="fld-row">
          <label className="fld grow">
            <span>{t("Local Clash proxy address")}</span>
            <input
              value={localClashUrl}
              placeholder="http://127.0.0.1:7897"
              onChange={(e) => { setLocalClashUrl(e.target.value); setLocalClashDirty(true); }}
            />
          </label>
        </div>
        {detected.length > 0 && (
          <div className="proxy-actions" style={{ marginBottom: 8 }}>
            {detected.map((item) => (
              <button
                key={item.port}
                type="button"
                className="btn xs"
                onClick={() => { setLocalClashUrl(item.url); setLocalClashDirty(true); }}
              >
                {item.url} ({item.hint})
              </button>
            ))}
          </div>
        )}
        <label className="extchk">
          <input
            type="checkbox"
            checked={routeNodesViaMihomo}
            onChange={(e) => setRouteNodesViaMihomo(e.target.checked)}
          />
          <span>{t("Route single-hop HTTP/SOCKS5 proxy nodes via Mihomo (recommended for Clash TUN bypass)")}</span>
        </label>
        <div className="proxy-actions" style={{ marginTop: 8 }}>
          <button type="button" className="btn primary" disabled={busy !== null} onClick={() => void handleSave()}>
            {busy === "save" ? t("Saving…") : t("Save network settings")}
          </button>
          <button type="button" className="btn" disabled={busy !== null} onClick={() => void handleDetect()}>
            {busy === "detect" ? t("Detecting…") : t("Auto-detect local Clash port")}
          </button>
        </div>
        {err && <div className="modal-err" role="alert">{err}</div>}
        {notice && <p className="hint" role="status">{notice}</p>}

        {(clashTunRules || clashVergeScript) && (
          <details className="fingerprint-settings" style={{ marginTop: 12 }}>
            <summary><span>{t("Clash / Mihomo TUN bypass rules")}</span></summary>
            <div className="proxy-settings">
              <small>
                {t("If Clash TUN mode is enabled, apply these rules at the top of Clash / Mihomo. Wrapping each rule with IN-TYPE,TUN ensures Direct and Proxy Node traffic bypasses TUN while Local Clash (127.0.0.1) traffic is never forced back to DIRECT under find-process-mode: strict.")}
              </small>
              <div className="segmented" role="tablist" aria-label={t("Clash / Mihomo TUN bypass rules")} style={{ alignSelf: "flex-start" }}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={ruleFormat === "yaml"}
                  className={ruleFormat === "yaml" ? "active" : ""}
                  onClick={() => setRuleFormat("yaml")}
                >
                  {t("Clash YAML rules")}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={ruleFormat === "verge-js"}
                  className={ruleFormat === "verge-js" ? "active" : ""}
                  onClick={() => setRuleFormat("verge-js")}
                >
                  {t("Clash Verge JS override")}
                </button>
              </div>
              {ruleFormat === "verge-js" && (
                <small>
                  {t("Paste into Clash Verge Rev → Subscriptions → Right-click → Edit Script (or Global Extend Script). Uses String.raw so backslashes are preserved intact.")}
                </small>
              )}
              <pre className="mono" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", overflowX: "auto", fontSize: 12, margin: 0 }}>
                {ruleFormat === "verge-js" ? clashVergeScript : clashTunRules}
              </pre>
              <div className="proxy-actions">
                <button
                  type="button"
                  className={ruleFormat === "yaml" ? "btn primary" : "btn"}
                  onClick={() => {
                    void navigator.clipboard?.writeText(clashTunRules);
                    setCopiedFormat("yaml");
                    setTimeout(() => setCopiedFormat((cur) => (cur === "yaml" ? null : cur)), 1800);
                  }}
                >
                  {copiedFormat === "yaml" ? t("Copied") : t("Copy YAML rules")}
                </button>
                <button
                  type="button"
                  className={ruleFormat === "verge-js" ? "btn primary" : "btn"}
                  onClick={() => {
                    void navigator.clipboard?.writeText(clashVergeScript);
                    setCopiedFormat("verge-js");
                    setTimeout(() => setCopiedFormat((cur) => (cur === "verge-js" ? null : cur)), 1800);
                  }}
                >
                  {copiedFormat === "verge-js" ? t("Copied") : t("Copy Clash Verge JS script")}
                </button>
              </div>
            </div>
          </details>
        )}
      </div>
    </section>
  );
}
