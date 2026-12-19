import { AlertTriangle, ShieldCheck } from "lucide-react";

import type { BouncerItem, BouncersResponse } from "../types";
import "../styles/components/BouncerStatus.scss";

const STATUS_LABEL: Record<BouncerItem["status"], string> = {
  ok: "OK",
  stale: "No pull",
  never: "Never pulled",
  revoked: "Revoked",
  idle: "On demand",
};

function formatPullAge(seconds: number | null) {
  if (seconds == null) return "never";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h ${String(minutes % 60).padStart(2, "0")}m ago`;

  return `${Math.floor(hours / 24)}d ago`;
}

export function BouncerBanner({ bouncers }: { bouncers: BouncersResponse | null }) {
  if (!bouncers?.available) return null;
  const problems = bouncers.bouncers.filter(
    (item) => item.status === "stale" || item.status === "never" || item.status === "revoked",
  );
  if (!problems.length) return null;

  return (
    <div className="dataBanner dataBannerError" role="alert">
      <strong>
        {problems.length === 1
          ? "A bouncer is not pulling decisions."
          : `${problems.length} bouncers are not pulling decisions.`}
      </strong>{" "}
      Blocked IPs may not be enforced.{" "}
      {problems.map((item) => `${item.name}: ${STATUS_LABEL[item.status]}`).join("; ")}.
    </div>
  );
}

export function BouncerCard({ bouncers }: { bouncers: BouncersResponse | null }) {
  if (!bouncers?.available) return null;
  const problems = bouncers.bouncers.filter(
    (item) => item.status === "stale" || item.status === "never" || item.status === "revoked",
  ).length;

  return (
    <div className={`bouncerCard${problems ? " bouncerCardWarn" : ""}`}>
      <div className="bouncerHead">
        {problems ? <AlertTriangle size={16} /> : <ShieldCheck size={16} />}
        <strong>Bouncers</strong>
        <span>
          {bouncers.bouncers.length
            ? problems
              ? `${problems} not pulling`
              : "all pulling"
            : "none"}
        </span>
      </div>
      {!bouncers.bouncers.length && (
        <p className="bouncerEmpty">No bouncer is registered, so nothing enforces decisions.</p>
      )}
      <ul>
        {bouncers.bouncers.map((item) => (
          <li
            key={item.name}
            className={`bouncer bouncer--${item.status}`}
            title={[item.type, item.version, item.ip].filter(Boolean).join(" · ")}
          >
            <span className="bouncerDot" aria-hidden="true" />
            <span className="bouncerName">{item.name}</span>
            <span className="bouncerMeta">
              {[item.type.replace(/^crowdsec-/, ""), item.version].filter(Boolean).join(" ")}
            </span>
            <span className="bouncerPull">
              {item.status === "ok" ? formatPullAge(item.ageSeconds) : STATUS_LABEL[item.status]}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
