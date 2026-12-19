import { ShieldAlert } from "lucide-react";

import { Metric } from "./Metric";

import type { BlockedIpsByOrigin } from "../types";
import "../styles/components/DecisionBlockedIpSummary.scss";

export function DecisionBlockedIpSummary({
  total,
  origins,
  activeOrigin,
  onToggle,
}: {
  total: number;
  origins: BlockedIpsByOrigin[];
  activeOrigin: string;
  onToggle: (origin: string) => void;
}) {
  return (
    <section className="decisionBlockedIpSummary" aria-label="Blocked IP address summary">
      <Metric icon={<ShieldAlert />} label="Blocked IP addresses" value={total} />
      <div
        className="decisionBlockedIpOrigins"
        aria-label="Blocked IP addresses by decision origin"
      >
        {origins.map((origin: BlockedIpsByOrigin) => (
          <button
            type="button"
            className={`decisionOrigin decisionOrigin--${origin.key}${activeOrigin === origin.key ? " active" : ""}`}
            key={origin.key}
            aria-pressed={activeOrigin === origin.key}
            title={
              activeOrigin === origin.key
                ? "Click to clear the origin filter"
                : `Show only ${origin.label} decisions`
            }
            onClick={() => onToggle(origin.key)}
          >
            <span>{origin.label}</span>
            <strong>{origin.count}</strong>
          </button>
        ))}
        {!origins.length && <span className="decisionOriginEmpty">No IP decisions</span>}
      </div>
    </section>
  );
}
