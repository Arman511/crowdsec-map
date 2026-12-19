import { Search, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { Metric } from "../components/Metric";
import { isIpv4 } from "../utils";

import type { AllowlistsResponse } from "../types";
import "../styles/pages/WhitelistsPage.scss";

export function WhitelistsPage({
  onSelectIp,
  refreshSeconds,
  refreshSignal,
}: {
  onSelectIp: (ip: string) => void;
  refreshSeconds: number;
  refreshSignal: number;
}) {
  const [data, setData] = useState<AllowlistsResponse | null>(null);

  const [loading, setLoading] = useState(true);

  const [error, setError] = useState("");

  const [newIp, setNewIp] = useState("");

  const [duration, setDuration] = useState("permanent");

  const [busy, setBusy] = useState(false);

  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);

  const [confirming, setConfirming] = useState<{ list: string; value: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch("/api/allowlists");

      const payload = (await response.json()) as AllowlistsResponse;
      if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
      setData(payload);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : String(loadError));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshSignal]);
  useEffect(() => {
    const interval = window.setInterval(load, refreshSeconds * 1000);

    return () => window.clearInterval(interval);
  }, [load, refreshSeconds]);

  const runAction = async (path: string, body: Record<string, string>, success: string) => {
    setBusy(true);
    setResult(null);
    try {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      const payload = (await response.json().catch(() => ({}))) as { error?: string };
      if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
      setResult({ ok: true, text: success });
      await load();
    } catch (actionError) {
      setResult({
        ok: false,
        text: actionError instanceof Error ? actionError.message : String(actionError),
      });
    } finally {
      setBusy(false);
      setConfirming(null);
    }
  };

  const addIp = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const ip = newIp.trim();
    if (!ip) return;
    void runAction(
      "/api/actions/allowlist",
      { ip, duration },
      `${ip} added to cs_map_allow; existing decisions removed.`,
    ).then(() => setNewIp(""));
  };

  return (
    <section className="decisionsView whitelistsView">
      <div className="decisionsSummary">
        <Metric icon={<ShieldCheck />} label="Allowlists" value={data?.lists.length || 0} />
        <Metric icon={<Search />} label="Allowlisted entries" value={data?.total || 0} />
      </div>
      {data?.available && data.actionsEnabled && (
        <form className="whitelistAddForm" onSubmit={addIp}>
          <input
            value={newIp}
            onChange={(event) => setNewIp(event.target.value)}
            placeholder="IP address to allowlist, e.g. 203.0.113.7"
            aria-label="IP address to allowlist"
            spellCheck={false}
          />
          <select value={duration} onChange={(event) => setDuration(event.target.value)}>
            <option value="permanent">Permanent</option>
            <option value="15m">15 minutes</option>
            <option value="1h">1 hour</option>
            <option value="24h">24 hours</option>
          </select>
          <button type="submit" disabled={busy || !newIp.trim()}>
            {busy ? "Adding…" : "Add to cs_map_allow"}
          </button>
        </form>
      )}
      {result && (
        <p className={`eventActionResult ${result.ok ? "ok" : "error"}`} role="status">
          {result.text}
        </p>
      )}
      {error && <div className="warning">whitelists: {error}</div>}
      {!error && data?.warning && <div className="warning">{data.warning}</div>}
      {!error && loading && !data && (
        <div className="modalLoading">Loading CrowdSec allowlists...</div>
      )}
      {data?.available && !data.lists.length && <p className="empty">No allowlists found</p>}
      {data?.lists.map((list) => (
        <div className="decisionsTableWrap whitelistList" key={list.name}>
          <h3>
            {list.name}{" "}
            <small>
              {list.items.length} {list.items.length === 1 ? "entry" : "entries"}
            </small>
          </h3>
          {list.description && <p className="whitelistDescription">{list.description}</p>}
          {list.error && <div className="warning">{list.error}</div>}
          {list.items.length > 0 && (
            <table className="decisionsTable">
              <thead>
                <tr>
                  <th>Value</th>
                  <th>Description</th>
                  <th>Added</th>
                  <th>Expires</th>
                  {data.actionsEnabled && <th />}
                </tr>
              </thead>
              <tbody>
                {list.items.map((item) => (
                  <tr
                    className={isIpv4(item.value) ? "clickableRow" : ""}
                    key={item.value}
                    onClick={() => isIpv4(item.value) && onSelectIp(item.value)}
                  >
                    <td>
                      <strong>{item.value}</strong>
                    </td>
                    <td>{item.description || "–"}</td>
                    <td>{item.createdAt ? new Date(item.createdAt).toLocaleString() : "–"}</td>
                    <td>
                      {item.expiration && !item.expiration.startsWith("0001")
                        ? new Date(item.expiration).toLocaleString()
                        : "never"}
                    </td>
                    {data.actionsEnabled && (
                      <td
                        className="whitelistRemoveCell"
                        onClick={(event) => event.stopPropagation()}
                      >
                        {confirming?.list === list.name && confirming.value === item.value ? (
                          <span className="whitelistConfirm">
                            Remove?
                            <button
                              type="button"
                              className="danger"
                              disabled={busy}
                              onClick={() =>
                                void runAction(
                                  "/api/actions/allowlist-remove",
                                  { list: list.name, value: item.value },
                                  `${item.value} removed from ${list.name}.`,
                                )
                              }
                            >
                              Yes
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => setConfirming(null)}
                            >
                              No
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="whitelistRemove"
                            onClick={() => setConfirming({ list: list.name, value: item.value })}
                          >
                            Remove
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ))}
    </section>
  );
}
