import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "./i18n.tsx";
import { qrMatrix, qrSvgPath } from "./qr.ts";
import type { CloudWalletDeposit, DepositResponse } from "../contracts/cloud-v1.ts";

export function formatUsd(cents: number, language = "en-US"): string {
  return new Intl.NumberFormat(language, { style: "currency", currency: "USD" }).format(cents / 100);
}

export function isStripeCheckoutUrl(url: unknown): url is string {
  return typeof url === "string" && /^https:\/\/checkout\.stripe\.com\/[A-Za-z0-9/_\-.#%=+~]{1,2000}$/.test(url);
}

async function depositStatus(depositId: string): Promise<CloudWalletDeposit> {
  const response = await fetch("/ui/api/cloud-store", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "deposit-status", depositId }),
  });
  let data: any = null;
  try { data = await response.json(); } catch {}
  if (response.ok && data?.ok === true) return (data as DepositResponse).deposit;
  throw new Error(data?.error || "Could not check payment status.");
}

const LATE_CREDIT_MS = 24 * 60 * 60 * 1000;

/** An expired or failed crypto deposit is still credited if the exact payment arrives within 24 hours. */
export function mayStillBeCredited(deposit: CloudWalletDeposit, now = Date.now()): boolean {
  return deposit.method === "crypto" && (deposit.status === "expired" || deposit.status === "failed") && now < deposit.createdAt + LATE_CREDIT_MS;
}

const sleep = (ms: number, signal: AbortSignal) => new Promise<void>((resolve) => {
  const timer = setTimeout(resolve, ms);
  signal.addEventListener("abort", () => { clearTimeout(timer); resolve(); }, { once: true });
});

/** Polls a deposit until it settles. Short network faults do not stop it. */
export async function watchDeposit(
  depositId: string,
  onUpdate: (deposit: CloudWalletDeposit) => void,
  signal: AbortSignal,
  intervalMs = 4000,
  lateIntervalMs = 30_000,
): Promise<CloudWalletDeposit | null> {
  let wait = intervalMs;
  while (!signal.aborted) {
    await sleep(wait, signal);
    if (signal.aborted) break;
    try {
      const deposit = await depositStatus(depositId);
      if (signal.aborted) break;
      onUpdate(deposit);
      if (deposit.status === "pending") wait = intervalMs;
      else if (mayStillBeCredited(deposit)) wait = lateIntervalMs;
      else return deposit;
    } catch {}
  }
  return null;
}

export function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);
  return now;
}

function countdown(expiresAt: number | null | undefined, now: number): string | null {
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) return null;
  const seconds = Math.max(0, Math.floor((expiresAt - now) / 1000));
  const hours = Math.floor(seconds / 3600), minutes = Math.floor((seconds % 3600) / 60), rest = seconds % 60;
  const pad = (value: number) => String(value).padStart(2, "0");
  return hours ? `${hours}:${pad(minutes)}:${pad(rest)}` : `${pad(minutes)}:${pad(rest)}`;
}

const GLYPHS = {
  card: "M3 6.5A1.5 1.5 0 014.5 5h15A1.5 1.5 0 0121 6.5v11a1.5 1.5 0 01-1.5 1.5h-15A1.5 1.5 0 013 17.5v-11zM3 10h18M7 15h3",
  coin: "M12 21a9 9 0 100-18 9 9 0 000 18zM9.5 8.5h4a2 2 0 010 4h-4m0 0h4.5a2 2 0 010 4H9.5m0-8v8m1.5-10v2m0 8v2",
} as const;

function Glyph({ name, className = "" }: { name: keyof typeof GLYPHS; className?: string }) {
  return <svg className={`store-glyph ${className}`} viewBox="0 0 24 24" aria-hidden="true"><path d={GLYPHS[name]} /></svg>;
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return <button type="button" className="btn xs" aria-label={label} onClick={() => {
    void navigator.clipboard?.writeText(value).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }, () => {});
  }}>{copied ? t("Copied") : t("Copy")}</button>;
}

export function QrCode({ value, label }: { value: string; label: string }) {
  const path = useMemo(() => {
    try { return { matrix: qrMatrix(value) }; } catch { return null; }
  }, [value]);
  if (!path) return null;
  const size = path.matrix.length + 8;
  return <svg className="store-qr" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label} shapeRendering="crispEdges">
    <rect width={size} height={size} fill="#fff" />
    <path d={qrSvgPath(path.matrix)} fill="#000" />
  </svg>;
}

export type ActiveDeposit = CloudWalletDeposit & { resumed?: boolean };

function DepositStatusLine({ deposit }: { deposit: ActiveDeposit }) {
  const { t, language } = useTranslation();
  const late = mayStillBeCredited(deposit);
  if (deposit.status === "paid") return <div className="tools-notice store-paid" role="status">{t("Payment received. {amount} was added to your balance.", { amount: formatUsd(deposit.amountCents, language) })}</div>;
  if (deposit.status === "expired") return late
    ? <div className="tools-notice" role="status">{t("Expired — if you already sent the exact amount, it will still be credited.")}</div>
    : <div className="tools-alert" role="alert">{t("This payment request expired. Start a new top-up if you still want to add funds.")}</div>;
  if (deposit.status === "failed") return late
    ? <div className="tools-notice" role="status">{t("The payment failed. If you already sent the exact amount, it will still be credited.")}</div>
    : <div className="tools-alert" role="alert">{t("The payment failed. You were not charged. Try again or choose another method.")}</div>;
  if (deposit.status === "disputed") return <div className="tools-alert" role="alert">{t("This payment is disputed. Support is reviewing it; your balance stays as it is until then.")}</div>;
  if (deposit.status === "refunded") return <div className="tools-alert" role="alert">{t("This payment was refunded. Support is reviewing it; your balance stays as it is until then.")}</div>;
  return <p className="store-waiting" role="status"><span className="store-dot" aria-hidden="true" />{t("Waiting for your payment… This page updates by itself.")}</p>;
}

export function CardPaymentView({ deposit }: { deposit: ActiveDeposit }) {
  const { t, language } = useTranslation();
  return <div className="store-payment">
    <div className="store-payment-head"><Glyph name="card" /><h4>{t("Pay {amount} by card", { amount: formatUsd(deposit.amountCents, language) })}</h4></div>
    {deposit.status === "pending" && (isStripeCheckoutUrl(deposit.card?.checkoutUrl)
      ? <>
        <p className="tools-hint">{t("Checkout opens in your browser on Stripe's secure page. Come back here when you are done.")}</p>
        <a className="btn primary store-payment-cta" href={deposit.card.checkoutUrl} target="_blank" rel="noreferrer">{deposit.resumed ? t("Reopen checkout ↗") : t("Open secure checkout ↗")}</a>
      </>
      : <p className="tools-hint">{t("Finish the card payment in your browser. This page updates when it arrives.")}</p>)}
    <DepositStatusLine deposit={deposit} />
  </div>;
}

export function CryptoPaymentView({ deposit, now = Date.now() }: { deposit: ActiveDeposit; now?: number }) {
  const { t, language } = useTranslation();
  const methods = deposit.crypto?.methods ?? [];
  const [methodId, setMethodId] = useState(methods[0]?.id ?? "");
  const method = methods.find((candidate) => candidate.id === methodId) ?? methods[0];
  const left = countdown(deposit.expiresAt, now);
  const head = <div className="store-payment-head"><Glyph name="coin" /><h4>{t("Pay {amount} in crypto", { amount: formatUsd(deposit.amountCents, language) })}</h4>
    {deposit.status === "pending" && left && <span className="store-timer tools-mono" title={t("Time left")}>{left}</span>}</div>;
  if (!method) return <div className="store-payment">{head}<DepositStatusLine deposit={deposit} /></div>;
  return <div className="store-payment">
    {head}
    {deposit.status === "pending" && <>
      {methods.length > 1 && <div className="segmented store-coins" role="radiogroup" aria-label={t("Coin and network")}>
        {methods.map((candidate) => <button key={candidate.id} type="button" role="radio" aria-checked={candidate.id === method.id} className={candidate.id === method.id ? "active" : ""} onClick={() => setMethodId(candidate.id)}>{candidate.label}</button>)}
      </div>}
      <div className="store-crypto">
        <QrCode value={method.paymentUri || method.address} label={t("QR code for the payment")} />
        <dl className="store-crypto-fields">
          <div className="store-field"><dt>{t("Send exactly")}</dt>
            <dd><strong className="tools-mono store-amount">{method.amount} {method.coin}</strong><CopyButton value={method.amount} label={t("Copy amount")} /></dd>
          </div>
          <div className="store-field"><dt>{t("Network")}</dt><dd><strong>{method.network}</strong></dd></div>
          <div className="store-field"><dt>{t("To this address")}</dt>
            <dd><code className="tools-mono store-address">{method.address}</code><CopyButton value={method.address} label={t("Copy address")} /></dd>
          </div>
        </dl>
      </div>
      <p className="store-note">{t("Send exactly this amount in one transfer. If your exchange deducts the withdrawal fee, add it on top.")}</p>
    </>}
    <DepositStatusLine deposit={deposit} />
  </div>;
}
