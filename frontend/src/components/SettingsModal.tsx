import { AlertTriangle, CheckCircle2, Copy, Info, X, XCircle } from "lucide-react";
import { useEffect, useState } from "react";

import { HOME, HOME_LOCATION_CHANGED_EVENT, HOME_STORAGE_KEY } from "../constants";

import type { DiagnosticsResponse } from "../types";
import "../styles/components/SettingsModal.scss";

const ICONS = {
  ok: CheckCircle2,
  warn: AlertTriangle,
  fail: XCircle,
  info: Info,
};

export function SettingsModal({
  hideInternal,
  onHideInternalChange,
  onClose,
}: {
  hideInternal: boolean;
  onHideInternalChange: (value: boolean) => void;
  onClose: () => void;
}) {
  const [diagnostics, setDiagnostics] = useState<DiagnosticsResponse | null>(null);

  const [checking, setChecking] = useState(false);

  const [error, setError] = useState("");

  const [copied, setCopied] = useState(false);

  const storedHome = readStoredHome();

  const [latitude, setLatitude] = useState(String(storedHome?.latitude ?? HOME.latitude));

  const [longitude, setLongitude] = useState(String(storedHome?.longitude ?? HOME.longitude));

  useEffect(() => {
    const close = (event: KeyboardEvent) => event.key === "Escape" && onClose();
    window.addEventListener("keydown", close);

    return () => window.removeEventListener("keydown", close);
  }, [onClose]);

  const runDiagnostics = async () => {
    setChecking(true);
    setError("");
    try {
      const response = await fetch("/api/system/diagnostics");
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setDiagnostics((await response.json()) as DiagnosticsResponse);
    } catch (diagnosticError) {
      setError(
        diagnosticError instanceof Error ? diagnosticError.message : String(diagnosticError),
      );
    } finally {
      setChecking(false);
    }
  };

  const copyReport = async () => {
    if (!diagnostics) return;
    const lines = diagnostics.checks.map(
      (check) => `[${check.status.toUpperCase()}] ${check.label}: ${check.detail}`,
    );
    try {
      await navigator.clipboard.writeText(
        [
          `CrowdSec Map ${diagnostics.version} diagnostics, ${diagnostics.generatedAt}`,
          ...lines,
        ].join("\n"),
      );
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      setError("Copy is unavailable here. Select the diagnostics text instead.");
    }
  };

  const parsedHome = parseHome(latitude, longitude);

  const saveHome = () => {
    if (!parsedHome) return;
    window.localStorage.setItem(HOME_STORAGE_KEY, JSON.stringify(parsedHome));
    window.dispatchEvent(new CustomEvent(HOME_LOCATION_CHANGED_EVENT));
  };

  const resetHome = () => {
    window.localStorage.removeItem(HOME_STORAGE_KEY);
    setLatitude(String(HOME.latitude));
    setLongitude(String(HOME.longitude));
    window.dispatchEvent(new CustomEvent(HOME_LOCATION_CHANGED_EVENT));
  };

  return (
    <div className="modalBackdrop" role="presentation" onClick={onClose}>
      <section
        className="hiddenMenuModal settingsModal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-title"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="modalHeader">
          <div>
            <h3 id="settings-title">Settings</h3>
            <p>Saved in this browser</p>
          </div>
          <button type="button" onClick={onClose} title="Close" aria-label="Close">
            <X size={18} />
          </button>
        </header>
        <div className="hiddenMenuContent">
          <label className="settingsRow">
            <input
              type="checkbox"
              checked={hideInternal}
              onChange={(event) => onHideInternalChange(event.target.checked)}
            />
            <span>
              <strong>Hide internal IPs</strong>
              <small>Excludes private, loopback and link-local addresses from Live attacks.</small>
            </span>
          </label>
          <div className="settingsGroup">
            <strong>Home location</strong>
            <small>Overrides the server HOME_LAT / HOME_LON values in this browser.</small>
            <div className="homeInputs">
              <label>
                <span>Latitude</span>
                <input
                  value={latitude}
                  onChange={(event) => setLatitude(event.target.value)}
                  inputMode="decimal"
                  aria-invalid={!parsedHome}
                />
              </label>
              <label>
                <span>Longitude</span>
                <input
                  value={longitude}
                  onChange={(event) => setLongitude(event.target.value)}
                  inputMode="decimal"
                  aria-invalid={!parsedHome}
                />
              </label>
              <button type="button" disabled={!parsedHome} onClick={saveHome}>
                Apply
              </button>
              <button type="button" onClick={resetHome}>
                Reset
              </button>
            </div>
            {!parsedHome && (
              <small className="homeError">Latitude must be -90..90 and longitude -180..180.</small>
            )}
          </div>
          <div className="settingsGroup diagnostics">
            <strong>Diagnostics</strong>
            <small>
              Checks CrowdSec, Docker, bouncers and log/data availability. Secrets are never shown.
            </small>
            <div className="homeInputs diagnosticsActions">
              <button type="button" disabled={checking} onClick={() => void runDiagnostics()}>
                {checking ? "Checking…" : diagnostics ? "Run again" : "Run checks"}
              </button>
              {diagnostics && (
                <button type="button" onClick={() => void copyReport()}>
                  <Copy size={13} /> {copied ? "Copied" : "Copy report"}
                </button>
              )}
            </div>
            {error && <small className="homeError">{error}</small>}
            {diagnostics && (
              <>
                <small className="diagnosticsSummary">
                  {diagnostics.summary.fail} failed · {diagnostics.summary.warn} warnings ·{" "}
                  {diagnostics.summary.ok} ok
                </small>
                <ul className="diagnosticsList">
                  {diagnostics.checks.map((check) => {
                    const Icon = ICONS[check.status];

                    return (
                      <li key={check.id} className={`diagnostic ${check.status}`}>
                        <Icon size={16} aria-label={check.status} />
                        <span>
                          <strong>{check.label}</strong>
                          <small>{check.detail}</small>
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}

function readStoredHome() {
  try {
    const stored = JSON.parse(window.localStorage.getItem(HOME_STORAGE_KEY) || "null");

    return parseHome(stored?.latitude, stored?.longitude);
  } catch {
    return null;
  }
}

function parseHome(latitude: unknown, longitude: unknown) {
  if (
    (typeof latitude === "string" && !latitude.trim()) ||
    (typeof longitude === "string" && !longitude.trim())
  ) {
    return null;
  }
  const lat = Number(latitude);

  const lon = Number(longitude);
  if (
    !Number.isFinite(lat) ||
    !Number.isFinite(lon) ||
    lat < -90 ||
    lat > 90 ||
    lon < -180 ||
    lon > 180
  ) {
    return null;
  }

  return { latitude: lat, longitude: lon };
}
