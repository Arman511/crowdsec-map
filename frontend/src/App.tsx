import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import packageInfo from "../package.json";

import { AgeLegend } from "./components/AgeLegend";
import { BouncerBanner } from "./components/BouncerStatus";
import { ExpandedMapModal } from "./components/ExpandedMapModal";
import { HiddenMenuModal } from "./components/HiddenMenuModal";
import { IpDetailModal } from "./components/IpDetailModal";
import {
  ActivityTrend,
  EventCollectionDrawer,
  EventDetailDrawer,
  EventTable,
  LiveFilterBar,
} from "./components/LiveEvents";
import { WorldMap } from "./components/LiveMap";
import { MetricDrilldownModal } from "./components/MetricDrilldownModal";
import { Panel } from "./components/Panel";
import { SettingsModal } from "./components/SettingsModal";
import { Sidebar } from "./components/Sidebar";
import { Timeline } from "./components/Timeline";
import { Toolbar } from "./components/Toolbar";
import { HIDE_INTERNAL_STORAGE_KEY, REFRESH_STORAGE_KEY, THEME_STORAGE_KEY } from "./constants";
import { DecisionsPage } from "./pages/DecisionsPage";
import { HistoryPage } from "./pages/HistoryPage";
import { HistoryView } from "./pages/HistoryView";
import { LivePage } from "./pages/LivePage";
import { ProtectionPage } from "./pages/ProtectionPage";
import { WhitelistsPage } from "./pages/WhitelistsPage";
import {
  buildFilterOptions,
  filterAttacks,
  isInternalIp,
  readStoredRefreshSeconds,
  readStoredTheme,
} from "./utils";

import type { Alert, AttacksResponse, BouncersResponse, EventDrilldown, MapGroup } from "./types";

import "./styles/App.scss";

const APP_VERSION = `v${packageInfo.version}`;

function App() {
  const [source, setSource] = useState("auto");

  const [refreshSeconds, setRefreshSeconds] = useState<number>(readStoredRefreshSeconds);

  const [theme, setTheme] = useState<"light" | "dark">(readStoredTheme);

  const [view, setView] = useState("history");

  const [hiddenMenuOpen, setHiddenMenuOpen] = useState(false);

  const [settingsOpen, setSettingsOpen] = useState(false);

  const [bouncers, setBouncers] = useState<BouncersResponse | null>(null);

  const [hideInternal, setHideInternal] = useState(
    () => window.localStorage.getItem(HIDE_INTERNAL_STORAGE_KEY) === "1",
  );

  const [data, setData] = useState<AttacksResponse | undefined>(undefined);

  const [loading, setLoading] = useState(true);

  const [error, setError] = useState("");

  const [metricMode, setMetricMode] = useState("");

  const [selectedIp, setSelectedIp] = useState("");

  const [selectedEvent, setSelectedEvent] = useState<Alert | undefined>(undefined);

  const [eventDrilldown, setEventDrilldown] = useState<EventDrilldown | undefined>(undefined);

  const [mapExpanded, setMapExpanded] = useState(false);

  const [viewRefreshSignals, setViewRefreshSignals] = useState({
    protection: 0,
    decisions: 0,
    whitelists: 0,
  });

  const [selectedMapGroup, setSelectedMapGroup] = useState<MapGroup | undefined>(undefined);

  const [filters, setFilters] = useState({
    query: "",
    country: "all",
    scenario: "all",
    origin: "all",
    age: "all",
  });

  const requestControllerRef = useRef<AbortController | null>(null);

  const loadData = useCallback(async () => {
    requestControllerRef.current?.abort();
    const controller = new AbortController();
    requestControllerRef.current = controller;
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`/api/attacks?source=${encodeURIComponent(source)}`, {
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setData(await response.json());
    } catch (loadError) {
      if (loadError instanceof Error && loadError.name === "AbortError") return;
      if (loadError instanceof Error) {
        setError(loadError.message);
      } else {
        setError(String(loadError));
      }
    } finally {
      if (requestControllerRef.current === controller) setLoading(false);
    }
  }, [source]);

  const loadBouncers = useCallback(async () => {
    try {
      const response = await fetch("/api/bouncers");
      if (response.ok) setBouncers((await response.json()) as BouncersResponse);
    } catch {
      // Bouncer monitoring is optional and must not block the dashboard.
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);
  useEffect(() => {
    void loadBouncers();
    const interval = window.setInterval(loadBouncers, refreshSeconds * 1000);

    return () => window.clearInterval(interval);
  }, [loadBouncers, refreshSeconds]);
  useEffect(() => {
    window.localStorage.setItem(REFRESH_STORAGE_KEY, String(refreshSeconds));
  }, [refreshSeconds]);
  useEffect(() => {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  }, [theme]);
  useEffect(() => {
    window.localStorage.setItem(HIDE_INTERNAL_STORAGE_KEY, hideInternal ? "1" : "0");
  }, [hideInternal]);
  useEffect(() => {
    const interval = window.setInterval(loadData, refreshSeconds * 1000);

    return () => window.clearInterval(interval);
  }, [refreshSeconds, loadData]);

  const attacks = useMemo(() => data?.alerts || [], [data?.alerts]);

  const totals = data?.totals || { alerts: 0, countries: 0, scenarios: 0, bans: 0, activeBans: 0 };

  const filterOptions = useMemo(() => buildFilterOptions(attacks), [attacks]);

  const filteredAttacks = useMemo(
    () =>
      filterAttacks(
        attacks.filter((attack) => !hideInternal || !isInternalIp(attack.ip)),
        filters,
      ),
    [attacks, filters, hideInternal],
  );

  useEffect(() => {
    if (selectedEvent && !filteredAttacks.includes(selectedEvent)) setSelectedEvent(undefined);
  }, [filteredAttacks, selectedEvent]);

  const closeEventPanels = useCallback(() => {
    setSelectedEvent(undefined);
    setEventDrilldown(undefined);
  }, []);

  const openEventDetail = useCallback((event: Alert) => {
    setEventDrilldown(undefined);
    setSelectedEvent(event);
  }, []);

  const openEventDrilldown = useCallback((detail: EventDrilldown) => {
    setSelectedEvent(undefined);
    setEventDrilldown(detail);
  }, []);

  const refreshCurrentView = useCallback(() => {
    if (view === "protection" || view === "decisions" || view === "whitelists") {
      setViewRefreshSignals((current) => ({
        ...current,
        [view]: current[view] + 1,
      }));

      return;
    }
    loadData();
  }, [loadData, view]);

  return (
    <main className={`appShell theme${theme === "light" ? "Light" : "Dark"}`}>
      <Sidebar
        data={data}
        totals={totals}
        attacks={filteredAttacks}
        onOpenMetric={setMetricMode}
        Panel={Panel}
        appVersion={APP_VERSION}
        bouncers={bouncers}
      />
      <section className={`mapStage mapStage--${view}`}>
        <Toolbar
          view={view}
          setView={setView}
          theme={theme}
          setTheme={setTheme}
          source={source}
          setSource={setSource}
          refreshSeconds={refreshSeconds}
          setRefreshSeconds={setRefreshSeconds}
          data={data}
          loading={loading}
          onRefresh={refreshCurrentView}
          onOpenHiddenMenu={() => setHiddenMenuOpen(true)}
          onOpenSettings={() => setSettingsOpen(true)}
        />
        <BouncerBanner bouncers={bouncers} />
        {view === "live" ? (
          <LivePage
            attacks={filteredAttacks}
            activeBans={data?.activeBans || []}
            data={data}
            error={error}
            filterOptions={filterOptions}
            filters={filters}
            loading={loading}
            mapExpanded={mapExpanded}
            onCloseEvent={closeEventPanels}
            onCloseMap={() => {
              setMapExpanded(false);
              setSelectedMapGroup(undefined);
            }}
            onEventDrilldown={(bucket) =>
              openEventDrilldown({
                title: `Attack activity · ${bucket.label}`,
                subtitle: `${bucket.count} attempts in this time segment`,
                attacks: bucket.attacks,
              })
            }
            onExpandMap={() => {
              setSelectedMapGroup(undefined);
              setMapExpanded(true);
            }}
            onInvestigate={(ip) => {
              closeEventPanels();
              setMapExpanded(false);
              setSelectedMapGroup(undefined);
              setSelectedIp(ip);
            }}
            onActionComplete={loadData}
            onSelectEvent={openEventDetail}
            onSelectMapGroup={(g) => {
              setSelectedMapGroup(g ?? undefined);
            }}
            onSetFilters={(f) => {
              if (typeof f === "function") {
                setFilters((prev) => f(prev) as typeof filters);
              } else {
                setFilters(f as typeof filters);
              }
            }}
            onInspectMap={(detail: EventDrilldown) => {
              setMapExpanded(false);
              setSelectedMapGroup(undefined);
              openEventDrilldown(detail);
            }}
            selectedEvent={selectedEvent}
            selectedMapGroup={selectedMapGroup}
            eventDrilldown={eventDrilldown}
            EventCollectionDrawer={EventCollectionDrawer}
            EventDetailDrawer={EventDetailDrawer}
            EventTable={EventTable}
            ExpandedMapModal={ExpandedMapModal}
            LiveFilterBar={LiveFilterBar}
            ActivityTrend={ActivityTrend}
            AgeLegend={AgeLegend}
            WorldMap={WorldMap}
            Timeline={Timeline}
          />
        ) : view === "history" ? (
          <HistoryPage HistoryView={HistoryView} />
        ) : view === "protection" ? (
          <ProtectionPage refreshSignal={viewRefreshSignals.protection} />
        ) : view === "decisions" ? (
          <DecisionsPage
            onSelectIp={setSelectedIp}
            refreshSeconds={refreshSeconds}
            refreshSignal={viewRefreshSignals.decisions}
          />
        ) : (
          <WhitelistsPage
            onSelectIp={setSelectedIp}
            refreshSeconds={refreshSeconds}
            refreshSignal={viewRefreshSignals.whitelists}
          />
        )}
        {hiddenMenuOpen && <HiddenMenuModal onClose={() => setHiddenMenuOpen(false)} />}
      </section>
      {metricMode && data && (
        <MetricDrilldownModal
          data={data}
          initialMode={metricMode}
          onClose={() => setMetricMode("")}
          onSelectIp={(ip) => {
            setMetricMode("");
            setSelectedIp(ip);
          }}
        />
      )}
      {selectedIp && <IpDetailModal ip={selectedIp} days={7} onClose={() => setSelectedIp("")} />}
      {settingsOpen && (
        <SettingsModal
          hideInternal={hideInternal}
          onHideInternalChange={setHideInternal}
          onClose={() => setSettingsOpen(false)}
        />
      )}
    </main>
  );
}

export default App;
