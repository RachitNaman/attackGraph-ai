"use client";

import { useState, useCallback, useMemo } from "react";

import {
  ReactFlow,
  Background,
  BackgroundVariant,
  Controls,
  useNodesState,
  useEdgesState,
  Handle,
  Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import { analyzeSampleGraph } from "@/lib/sampleAnalysis";

// ─── Sample graph ─────────────────────────────────────────────────────────────
// The same seeded graph the in-browser analysis runs over. Nothing here calls a
// backend: analyzeSampleGraph() walks these nodes and edges in the page.
const SEED_NODES = [
  { id:"internet",      type:"hostNode",     position:{x:260,y:10},  data:{label:"Internet",      sub:"External",          type:"internet", ip:"0.0.0.0/0",    critical:false, vuln_count:0 }},
  { id:"web-server",    type:"hostNode",     position:{x:260,y:110}, data:{label:"web-server-01", sub:"DMZ · nginx 1.18",  type:"host",     ip:"203.0.113.10", critical:false, vuln_count:2 }},
  { id:"cve-log4shell", type:"vulnNode",     position:{x:60,y:220},  data:{label:"CVE-2021-44228",sub:"Log4Shell · RCE",   cvss:10.0, exploitable:true }},
  { id:"cve-openssh",   type:"vulnNode",     position:{x:460,y:220}, data:{label:"CVE-2023-38408",sub:"OpenSSH · RCE",     cvss:9.8,  exploitable:true }},
  { id:"app-server",    type:"hostNode",     position:{x:260,y:330}, data:{label:"app-server-01", sub:"Internal · Tomcat", type:"host",     ip:"10.0.1.20",    critical:false, vuln_count:1 }},
  { id:"cve-pwnkit",    type:"vulnNode",     position:{x:460,y:430}, data:{label:"CVE-2021-4034", sub:"PwnKit · Priv Esc", cvss:7.8,  exploitable:true }},
  { id:"db-server",     type:"hostNode",     position:{x:260,y:520}, data:{label:"db-server-01",  sub:"Internal · Critical",type:"host",    ip:"10.0.2.50",    critical:true,  vuln_count:1 }},
  { id:"postgres",      type:"databaseNode", position:{x:60,y:620},  data:{label:"production-db", sub:"PostgreSQL · PII" }},
  { id:"root-user",     type:"userNode",     position:{x:460,y:620}, data:{label:"root",          sub:"Admin account",     is_admin:true }},
];

const SEED_EDGES = [
  { id:"e1", source:"internet",     target:"web-server",    type:"attackEdge", data:{label:"CONNECTS_TO"  }},
  { id:"e2", source:"web-server",   target:"cve-log4shell", type:"attackEdge", data:{label:"HAS_VULN"     }},
  { id:"e3", source:"web-server",   target:"cve-openssh",   type:"attackEdge", data:{label:"HAS_VULN"     }},
  { id:"e4", source:"web-server",   target:"app-server",    type:"attackEdge", data:{label:"CONNECTS_TO"  }},
  { id:"e5", source:"app-server",   target:"cve-pwnkit",    type:"attackEdge", data:{label:"HAS_VULN"     }},
  { id:"e6", source:"app-server",   target:"db-server",     type:"attackEdge", data:{label:"CONNECTS_TO"  }},
  { id:"e7", source:"db-server",    target:"postgres",      type:"attackEdge", data:{label:"RUNS"         }},
  { id:"e8", source:"cve-pwnkit",   target:"root-user",     type:"attackEdge", data:{label:"ESCALATES_TO" }},
  { id:"e9", source:"root-user",    target:"postgres",      type:"attackEdge", data:{label:"CAN_ACCESS"   }},
];

const DEFAULT_QUERY = "How can an attacker reach the database?";

const EXAMPLE_QUERIES = [
  DEFAULT_QUERY,
  "What is the blast radius if web-server-01 is compromised?",
  "Show all privilege escalation paths to root",
];

// ─── Icons ────────────────────────────────────────────────────────────────────
const GLYPHS = {
  graph:  <><rect x="9" y="3.2" width="6" height="4.8" rx="1.4"/><rect x="3" y="16" width="6" height="4.8" rx="1.4"/><rect x="15" y="16" width="6" height="4.8" rx="1.4"/><path d="M12 8v4M6 16v-2h12v2"/></>,
  spark:  <><path d="M12 3.6 13.9 9l5.5 1.9-5.5 1.9L12 18.3l-1.9-5.5L4.6 10.9 10.1 9z"/></>,
  layers: <><path d="M12 4 20 8.4 12 12.8 4 8.4z"/><path d="M4 13.4 12 17.8l8-4.4"/></>,
  shield: <><path d="M12 3.6 19 6.1v5.4c0 4.2-2.9 7.5-7 8.9-4.1-1.4-7-4.7-7-8.9V6.1z"/><path d="M9.2 11.9l2 2 3.6-3.9"/></>,
  server: <><rect x="4" y="4.4" width="16" height="6.2" rx="1.7"/><rect x="4" y="13.4" width="16" height="6.2" rx="1.7"/><path d="M7.4 7.5h.02M7.4 16.5h.02"/></>,
  bug:    <><path d="M9.2 6.4a2.8 2.8 0 0 1 5.6 0"/><rect x="7" y="8.4" width="10" height="8.2" rx="3.1"/><path d="M3.6 12h3.4M17 12h3.4M4.6 6.6 7 8.1M19.4 6.6 17 8.1M4.6 17.4 7 15.9M19.4 17.4 17 15.9"/></>,
  db:     <><ellipse cx="12" cy="6.6" rx="6.9" ry="2.7"/><path d="M5.1 6.6v10.8c0 1.5 3.1 2.7 6.9 2.7s6.9-1.2 6.9-2.7V6.6"/><path d="M5.1 12c0 1.5 3.1 2.7 6.9 2.7s6.9-1.2 6.9-2.7"/></>,
  user:   <><circle cx="12" cy="8.4" r="3.4"/><path d="M5.2 20c0-3.5 3-5.4 6.8-5.4s6.8 1.9 6.8 5.4"/></>,
  play:   <><path d="M9 7.2 17 12l-8 4.8z"/></>,
  check:  <><path d="M5 12.6 9.6 17 19 6.8"/></>,
  search: <><circle cx="11" cy="11" r="6"/><path d="M15.6 15.6 20 20"/></>,
  bolt:   <><path d="M13 3.5 6.5 13.2h4.6L10.6 20.5 17.5 10.6h-4.7z"/></>,
  arrow:  <><path d="M5 12h13"/><path d="M13.4 6.9 18.6 12l-5.2 5.1"/></>,
  info:   <><circle cx="12" cy="12" r="8.2"/><path d="M12 11v5.2M12 8.1h.02"/></>,
};

function Glyph({ name, size = 16, stroke = 1.7, className, style }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={stroke}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      style={style}
      aria-hidden="true"
    >
      {GLYPHS[name]}
    </svg>
  );
}

// ─── Graph nodes ──────────────────────────────────────────────────────────────
function NodeHandles({ color }) {
  const style = { background: color, border: "2px solid #0b0d12", width: 7, height: 7 };
  return (
    <>
      <Handle type="target" position={Position.Top} style={style} />
      <Handle type="source" position={Position.Bottom} style={style} />
    </>
  );
}

function HostNode({ data, selected }) {
  const isInternet = data.type === "internet";
  const accent = isInternet ? "#7c88a8" : data.critical ? "#a678ff" : "#5b9bff";
  return (
    <div className={`ag-node${selected ? " is-selected" : ""}`} style={{ "--accent": accent }}>
      <NodeHandles color={accent} />
      <div className="ag-node__row">
        <span className="ag-node__icon"><Glyph name={isInternet ? "shield" : "server"} size={13} /></span>
        <div className="ag-node__text">
          <div className="ag-node__title">{data.label}</div>
          <div className="ag-node__sub">{data.sub}</div>
        </div>
      </div>
      {data.ip && <div className="ag-node__meta">{data.ip}</div>}
      {data.vuln_count > 0 && (
        <div className="ag-node__tags">
          <span className="ag-tag ag-tag--warn">{data.vuln_count} {data.vuln_count > 1 ? "CVEs" : "CVE"}</span>
        </div>
      )}
    </div>
  );
}

function VulnNode({ data, selected }) {
  const accent = data.cvss >= 9 ? "#ff5f74" : data.cvss >= 7 ? "#ffa63d" : "#ffd166";
  return (
    <div className={`ag-node ag-node--vuln${selected ? " is-selected" : ""}`} style={{ "--accent": accent }}>
      <NodeHandles color={accent} />
      <div className="ag-node__row">
        <span className="ag-node__icon"><Glyph name="bug" size={13} /></span>
        <div className="ag-node__text">
          <div className="ag-node__title">{data.label}</div>
          <div className="ag-node__sub">{data.sub}</div>
        </div>
      </div>
      <div className="ag-node__tags">
        <span className="ag-tag" style={{ color: accent, borderColor: `${accent}40`, background: `${accent}14` }}>
          CVSS {data.cvss.toFixed(1)}
        </span>
        {data.exploitable && <span className="ag-tag ag-tag--crit">exploitable</span>}
      </div>
    </div>
  );
}

function DatabaseNode({ data, selected }) {
  const accent = "#c084fc";
  return (
    <div className={`ag-node${selected ? " is-selected" : ""}`} style={{ "--accent": accent }}>
      <NodeHandles color={accent} />
      <div className="ag-node__row">
        <span className="ag-node__icon"><Glyph name="db" size={13} /></span>
        <div className="ag-node__text">
          <div className="ag-node__title">{data.label}</div>
          <div className="ag-node__sub">{data.sub}</div>
        </div>
      </div>
      <div className="ag-node__tags">
        <span className="ag-tag ag-tag--sensitive">crown jewel</span>
      </div>
    </div>
  );
}

function UserNode({ data, selected }) {
  const accent = data.is_admin ? "#ff8f6b" : "#67e8f9";
  return (
    <div className={`ag-node${selected ? " is-selected" : ""}`} style={{ "--accent": accent }}>
      <NodeHandles color={accent} />
      <div className="ag-node__row">
        <span className="ag-node__icon"><Glyph name="user" size={13} /></span>
        <div className="ag-node__text">
          <div className="ag-node__title">{data.label}</div>
          <div className="ag-node__sub">{data.sub}</div>
        </div>
      </div>
      {data.is_admin && (
        <div className="ag-node__tags">
          <span className="ag-tag ag-tag--crit">admin</span>
        </div>
      )}
    </div>
  );
}

function AttackEdge({ id, sourceX, sourceY, targetX, targetY, data, selected }) {
  const midY = (sourceY + targetY) / 2;
  const d = `M ${sourceX} ${sourceY} C ${sourceX} ${midY} ${targetX} ${midY} ${targetX} ${targetY}`;
  const risky = ["HAS_VULN", "ESCALATES_TO"].includes(data?.label);
  const stroke = risky ? (selected ? "#ff5f74" : "rgba(255,95,116,0.38)") : selected ? "#7c8bff" : "rgba(150,163,196,0.22)";
  return (
    <g>
      <path
        id={id}
        d={d}
        fill="none"
        stroke={stroke}
        strokeWidth={selected ? 1.8 : 1.1}
        strokeDasharray={risky ? "0" : "5 4"}
        strokeLinecap="round"
      />
      {data?.label && (
        <text className="ag-edge-label" fill={risky ? "rgba(255,140,155,0.75)" : "rgba(150,163,196,0.62)"}>
          <textPath href={`#${id}`} startOffset="50%" textAnchor="middle">{data.label}</textPath>
        </text>
      )}
    </g>
  );
}

const nodeTypes = { hostNode: HostNode, vulnNode: VulnNode, databaseNode: DatabaseNode, userNode: UserNode };
const edgeTypes = { attackEdge: AttackEdge };

// ─── UI primitives ────────────────────────────────────────────────────────────
const RISK = {
  CRITICAL: { color: "#ff5f74", tint: "rgba(255,95,116,0.12)", border: "rgba(255,95,116,0.35)" },
  HIGH:     { color: "#ffa63d", tint: "rgba(255,166,61,0.12)", border: "rgba(255,166,61,0.32)" },
  MEDIUM:   { color: "#ffd166", tint: "rgba(255,209,102,0.12)", border: "rgba(255,209,102,0.30)" },
  LOW:      { color: "#3ddc97", tint: "rgba(61,220,151,0.12)",  border: "rgba(61,220,151,0.30)" },
};

function riskOf(level) {
  return RISK[level] || RISK.LOW;
}

function RiskBadge({ level, size = "sm" }) {
  const r = riskOf(level);
  return (
    <span
      className={`ag-risk${size === "lg" ? " ag-risk--lg" : ""}`}
      style={{ color: r.color, background: r.tint, borderColor: r.border }}
    >
      <span className="ag-risk__dot" style={{ background: r.color }} />
      {level}
    </span>
  );
}

function StatCard({ label, value, sub, icon, accent }) {
  return (
    <div className="ag-stat">
      <div className="ag-stat__top">
        <span className="ag-stat__label">{label}</span>
        <span className="ag-stat__icon" style={accent ? { color: accent } : undefined}>
          <Glyph name={icon} size={14} />
        </span>
      </div>
      <div className="ag-stat__value" style={accent ? { color: accent } : undefined}>{value}</div>
      {sub && <div className="ag-stat__sub">{sub}</div>}
    </div>
  );
}

function splitRecommendation(text) {
  const effort = /\(Effort:\s*([A-Z]+)\)\s*$/.exec(text || "");
  const body = (text || "").replace(/\s*\(Effort:\s*[A-Z]+\)\s*$/, "").replace(/^\[P\d+\]\s*/, "");
  return { body, effort: effort ? effort[1] : null };
}

function PathHops({ summary }) {
  const hops = String(summary || "").split(" \u2192 ");
  return (
    <div className="ag-hops">
      {hops.map((hop, i) => {
        const cve = /\((CVE-[^)]+)\)/.exec(hop);
        const label = hop.replace(/\s*\(CVE-[^)]+\)/, "");
        return (
          <span className="ag-hops__item" key={`${hop}-${i}`}>
            {i > 0 && <span className="ag-hops__arrow"><Glyph name="arrow" size={11} /></span>}
            <span className={`ag-hop${cve ? " ag-hop--cve" : ""}`}>
              {label}
              {cve && <span className="ag-hop__cve">{cve[1]}</span>}
            </span>
          </span>
        );
      })}
    </div>
  );
}

// ─── Analysis panel ───────────────────────────────────────────────────────────
function AnalysisPanel({ onAnalyze, result, loading, panelRef }) {
  const [query, setQuery] = useState(DEFAULT_QUERY);

  const submit = () => {
    if (!loading) onAnalyze(query);
  };

  return (
    <section className="ag-panel" ref={panelRef}>
      <header className="ag-panel__head">
        <div>
          <h2 className="ag-panel__title">Analysis</h2>
          <p className="ag-panel__hint">Ask a question about the sample graph</p>
        </div>
        <span className="ag-chip ag-chip--quiet">
          <Glyph name="spark" size={11} /> in-browser
        </span>
      </header>

      <div className="ag-composer">
        <textarea
          className="ag-input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) submit();
          }}
          rows={3}
          placeholder="Ask about attack paths..."
          spellCheck={false}
        />
        <button className="ag-btn ag-btn--primary" onClick={submit} disabled={loading}>
          {loading ? <span className="ag-spinner" /> : <Glyph name="play" size={13} />}
          {loading ? "Analyzing" : "Run analysis"}
        </button>
        <div className="ag-examples">
          {EXAMPLE_QUERIES.map((q) => (
            <button
              key={q}
              className={`ag-example${q === query ? " is-active" : ""}`}
              onClick={() => setQuery(q)}
              title={q}
            >
              {q}
            </button>
          ))}
        </div>
      </div>

      <div className="ag-results">
        {loading && (
          <div className="ag-skeleton">
            <div className="ag-skeleton__bar" style={{ width: "42%" }} />
            <div className="ag-skeleton__bar" style={{ width: "92%" }} />
            <div className="ag-skeleton__bar" style={{ width: "78%" }} />
            <div className="ag-skeleton__bar" style={{ width: "86%" }} />
          </div>
        )}

        {!loading && result && (
          <div className="ag-result">
            <div
              className="ag-verdict"
              style={{ background: riskOf(result.risk_level).tint, borderColor: riskOf(result.risk_level).border }}
            >
              <div className="ag-verdict__left">
                <RiskBadge level={result.risk_level} size="lg" />
                <span className="ag-verdict__text">
                  {result.total_paths_found === 0
                    ? "No path found"
                    : `${result.total_paths_found} attack path${result.total_paths_found === 1 ? "" : "s"} found`}
                </span>
              </div>
              <span className="ag-verdict__meta">{result.duration_ms} ms</span>
            </div>

            <p className="ag-source">
              {result.mode === "live-api"
                ? "Answered by the live API"
                : "Computed in your browser from the sample graph, no backend call"}
            </p>

            <div className="ag-block">
              <div className="ag-block__label">Summary</div>
              <p className="ag-block__body">{result.executive_summary}</p>
            </div>

            {result.path_summaries?.length > 0 && (
              <div className="ag-block">
                <div className="ag-block__label">Attack paths</div>
                <div className="ag-paths">
                  {result.path_summaries.map((p, i) => (
                    <div className="ag-path" key={`path-${i}`}>
                      <span className="ag-path__index">{i + 1}</span>
                      <PathHops summary={p} />
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.recommendations?.length > 0 && (
              <div className="ag-block">
                <div className="ag-block__label">Remediation</div>
                <div className="ag-recs">
                  {result.recommendations.map((rec, i) => {
                    const { body, effort } = splitRecommendation(rec);
                    return (
                      <div className="ag-rec" key={`rec-${i}`}>
                        <span className="ag-rec__check"><Glyph name="check" size={11} /></span>
                        <p className="ag-rec__text">{body}</p>
                        {effort && <span className="ag-rec__effort">{effort}</span>}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="ag-metrics">
              <div className="ag-metric">
                <span className="ag-metric__label">Max CVSS</span>
                <span className="ag-metric__value" style={{ color: result.highest_cvss >= 9 ? "#ff5f74" : "#ffa63d" }}>
                  {Number(result.highest_cvss || 0).toFixed(1)}
                </span>
              </div>
              <div className="ag-metric">
                <span className="ag-metric__label">Public exploit</span>
                <span className="ag-metric__value" style={{ color: result.has_public_exploit ? "#ff5f74" : "#3ddc97" }}>
                  {result.has_public_exploit ? "Yes" : "No"}
                </span>
              </div>
              <div className="ag-metric">
                <span className="ag-metric__label">Act now</span>
                <span className="ag-metric__value" style={{ color: result.immediate_action_required ? "#ff5f74" : "#3ddc97" }}>
                  {result.immediate_action_required ? "Yes" : "No"}
                </span>
              </div>
            </div>
          </div>
        )}

        {!loading && !result && (
          <div className="ag-empty">
            <span className="ag-empty__icon"><Glyph name="spark" size={18} /></span>
            <p className="ag-empty__title">Nothing analyzed yet</p>
            <p className="ag-empty__text">
              Run a query to trace attack paths through the sample graph. The analysis runs in this page.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}

// ─── Assets view ──────────────────────────────────────────────────────────────
function AssetsPanel() {
  const assets = useMemo(() => {
    const vulnsByHost = new Map();
    for (const e of SEED_EDGES) {
      if (e.data?.label !== "HAS_VULN") continue;
      const vuln = SEED_NODES.find((n) => n.id === e.target);
      if (!vuln) continue;
      vulnsByHost.set(e.source, [...(vulnsByHost.get(e.source) || []), vuln]);
    }
    return SEED_NODES
      .filter((n) => n.type === "databaseNode" || (n.type === "hostNode" && n.data.type === "host"))
      .map((n) => {
        const vulns = vulnsByHost.get(n.id) || [];
        const maxCvss = vulns.reduce((m, v) => Math.max(m, v.data?.cvss || 0), 0);
        const risk = maxCvss >= 9 ? "HIGH" : maxCvss >= 7 ? "MEDIUM" : n.type === "databaseNode" ? "HIGH" : "LOW";
        return {
          id: n.id,
          name: n.data.label,
          sub: n.data.sub,
          ip: n.data.ip || "internal only",
          kind: n.type === "databaseNode" ? "Database" : "Host",
          vulns: vulns.length,
          maxCvss,
          risk,
        };
      });
  }, []);

  return (
    <section className="ag-panel ag-panel--wide">
      <header className="ag-panel__head">
        <div>
          <h2 className="ag-panel__title">Assets</h2>
          <p className="ag-panel__hint">Hosts and data stores in the sample graph</p>
        </div>
        <span className="ag-chip ag-chip--quiet">{assets.length} assets</span>
      </header>
      <div className="ag-table">
        {assets.map((a) => (
          <div className="ag-row" key={a.id}>
            <span className="ag-row__icon"><Glyph name={a.kind === "Database" ? "db" : "server"} size={14} /></span>
            <div className="ag-row__main">
              <div className="ag-row__name">{a.name}</div>
              <div className="ag-row__sub">{a.kind} · {a.ip}</div>
            </div>
            <div className="ag-row__cell">
              <span className="ag-row__cell-label">CVEs</span>
              <span className="ag-row__cell-value" style={{ color: a.vulns ? "#ffa63d" : "var(--muted)" }}>{a.vulns}</span>
            </div>
            <div className="ag-row__cell">
              <span className="ag-row__cell-label">Max CVSS</span>
              <span className="ag-row__cell-value">{a.maxCvss ? a.maxCvss.toFixed(1) : "—"}</span>
            </div>
            <RiskBadge level={a.risk} />
          </div>
        ))}
      </div>
    </section>
  );
}

// ─── Graph panel ──────────────────────────────────────────────────────────────
function GraphPanel({ nodes, edges, onNodesChange, onEdgesChange, onRun, loading }) {
  const legend = [
    { label: "Host", color: "#5b9bff" },
    { label: "Vulnerability", color: "#ff5f74" },
    { label: "Crown jewel", color: "#c084fc" },
    { label: "Account", color: "#ff8f6b" },
  ];

  return (
    <section className="ag-panel ag-panel--graph">
      <header className="ag-panel__head">
        <div>
          <h2 className="ag-panel__title">Attack graph</h2>
          <p className="ag-panel__hint">{nodes.length} nodes · {edges.length} relationships</p>
        </div>
        <div className="ag-legend">
          {legend.map((l) => (
            <span className="ag-legend__item" key={l.label}>
              <span className="ag-legend__dot" style={{ background: l.color }} />
              {l.label}
            </span>
          ))}
        </div>
      </header>

      <div className="ag-canvas">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          fitView
          fitViewOptions={{ padding: 0.12 }}
          minZoom={0.4}
          maxZoom={1.6}
          proOptions={{ hideAttribution: true }}
          style={{ background: "transparent" }}
        >
          <Background variant={BackgroundVariant.Dots} color="rgba(255,255,255,0.10)" gap={26} size={1} />
          <Controls showInteractive={false} position="bottom-left" />
        </ReactFlow>

        <button className="ag-fab" onClick={onRun} disabled={loading}>
          <Glyph name="spark" size={14} />
          {loading ? "Analyzing" : "Analyze with AI"}
        </button>
      </div>
    </section>
  );
}

// ─── Dashboard ────────────────────────────────────────────────────────────────
export default function AttackGraphDashboard() {
  const [activeView, setActiveView] = useState("graph");
  const [nodes, setNodes, onNodesChange] = useNodesState(SEED_NODES);
  const [edges, setEdges, onEdgesChange] = useEdgesState(SEED_EDGES);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  // Headline numbers come from the same in-browser analysis the button runs,
  // over the default question, so the strip can never drift from the graph.
  const baseline = useMemo(
    () => analyzeSampleGraph({ nodes: SEED_NODES, edges: SEED_EDGES, query: DEFAULT_QUERY }),
    []
  );

  const hostCount = SEED_NODES.filter((n) => n.type === "hostNode" && n.data.type === "host").length;
  const vulnNodes = SEED_NODES.filter((n) => n.type === "vulnNode");
  const exploitable = vulnNodes.filter((n) => n.data.exploitable).length;

  const handleAnalyze = useCallback(async (query) => {
    setLoading(true);
    setActiveView((v) => (v === "assets" ? "analysis" : v));
    try {
      // The demo runs the analysis in the browser over the sample graph. Point
      // it at a running backend with NEXT_PUBLIC_USE_LIVE_API=true plus
      // NEXT_PUBLIC_API_URL (see the README); otherwise nothing leaves the page.
      const apiUrl = process.env.NEXT_PUBLIC_API_URL;
      if (process.env.NEXT_PUBLIC_USE_LIVE_API === "true" && apiUrl) {
        try {
          const res = await fetch(`${apiUrl}/api/v1/analysis/analyze`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ query, max_hops: 8 }),
            signal: AbortSignal.timeout(20000),
          });
          if (res.ok) {
            setResult({ ...(await res.json()), mode: "live-api" });
            return;
          }
        } catch {
          // fall through to the in-browser analysis below
        }
      }
      setResult(analyzeSampleGraph({ nodes: SEED_NODES, edges: SEED_EDGES, query }));
    } finally {
      setLoading(false);
    }
  }, []);

  const nav = [
    { id: "graph", label: "Attack graph", icon: "graph" },
    { id: "analysis", label: "Analysis", icon: "spark" },
    { id: "assets", label: "Assets", icon: "layers" },
  ];

  return (
    <div className="ag-root">
      <aside className="ag-rail">
        <div className="ag-logo"><Glyph name="shield" size={17} stroke={1.9} /></div>
        <nav className="ag-nav">
          {nav.map((item) => (
            <button
              key={item.id}
              className={`ag-nav__btn${activeView === item.id ? " is-active" : ""}`}
              onClick={() => setActiveView(item.id)}
              title={item.label}
              aria-label={item.label}
            >
              <Glyph name={item.icon} size={17} />
            </button>
          ))}
        </nav>
      </aside>

      <div className="ag-main">
        <header className="ag-topbar">
          <div className="ag-brand">
            <span className="ag-logo ag-logo--sm"><Glyph name="shield" size={14} stroke={1.9} /></span>
            <span className="ag-brand__name">AttackGraph</span>
            <span className="ag-brand__ai">AI</span>
            <span className="ag-brand__sep" />
            <span className="ag-brand__env">Sample environment</span>
          </div>

          <div className="ag-tabs">
            {nav.map((item) => (
              <button
                key={item.id}
                className={`ag-tab${activeView === item.id ? " is-active" : ""}`}
                onClick={() => setActiveView(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="ag-topbar__right">
            <span
              className="ag-chip"
              title="This deployment runs the attack-path analysis in your browser over the seeded sample graph. The Neo4j, Qdrant and Gemini pipeline lives in backend/ and is not deployed here."
            >
              <Glyph name="info" size={11} />
              Sample graph · runs in your browser
            </span>
          </div>
        </header>

        <div className="ag-scroll">
          <div className="ag-stats">
            <StatCard label="Hosts" value={hostCount} sub="1 internet-facing" icon="server" />
            <StatCard
              label="Vulnerabilities"
              value={vulnNodes.length}
              sub={`${exploitable} exploitable`}
              icon="bug"
              accent="#ffa63d"
            />
            <StatCard
              label="Attack paths"
              value={baseline.total_paths_found}
              sub="to the database"
              icon="graph"
              accent="#ff5f74"
            />
            <StatCard
              label="Highest CVSS"
              value={Number(baseline.highest_cvss || 0).toFixed(1)}
              sub="CVE-2021-44228"
              icon="bolt"
              accent="#ff5f74"
            />
            <StatCard
              label="Risk level"
              value={<RiskBadge level={baseline.risk_level} size="lg" />}
              sub={baseline.immediate_action_required ? "Immediate action" : "Monitor"}
              icon="shield"
            />
          </div>

          {activeView === "assets" ? (
            <div className="ag-body ag-body--single">
              <AssetsPanel />
            </div>
          ) : activeView === "analysis" ? (
            <div className="ag-body ag-body--single">
              <AnalysisPanel onAnalyze={handleAnalyze} result={result} loading={loading} />
            </div>
          ) : (
            <div className="ag-body">
              <GraphPanel
                nodes={nodes}
                edges={edges}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onRun={() => handleAnalyze(DEFAULT_QUERY)}
                loading={loading}
              />
              <AnalysisPanel onAnalyze={handleAnalyze} result={result} loading={loading} />
            </div>
          )}
        </div>
      </div>

      <style>{`
        .ag-root{
          --bg:#07080c; --surface:#0b0d13; --panel:#0f121a; --elev:#151926;
          --line:rgba(255,255,255,.07); --line-2:rgba(255,255,255,.12);
          --text:#e9edf6; --muted:#96a0b6; --dim:#6a7288;
          --brand:#6d7cff; --brand-2:#38d3e6;
          --mono: var(--font-geist-mono), ui-monospace, SFMono-Regular, Menlo, monospace;
          display:flex; height:100dvh; overflow:hidden;
          background:
            radial-gradient(900px 460px at 10% -12%, rgba(109,124,255,.16), transparent 62%),
            radial-gradient(760px 420px at 94% -10%, rgba(56,211,230,.10), transparent 64%),
            var(--bg);
          color:var(--text);
          font-family: var(--font-geist-sans), ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
          -webkit-font-smoothing:antialiased;
        }
        .ag-root *{box-sizing:border-box}
        .ag-root ::-webkit-scrollbar{width:8px;height:8px}
        .ag-root ::-webkit-scrollbar-thumb{background:rgba(255,255,255,.10);border-radius:8px}
        .ag-root ::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.18)}
        .ag-root ::-webkit-scrollbar-track{background:transparent}

        .ag-rail{
          width:74px;flex-shrink:0;display:flex;flex-direction:column;align-items:center;
          gap:10px;padding:16px 0 18px;border-right:1px solid var(--line);
          background:rgba(9,11,16,.6);backdrop-filter:blur(14px);
        }
        .ag-logo{
          width:38px;height:38px;border-radius:12px;display:grid;place-items:center;color:#fff;
          background:linear-gradient(145deg,#6d7cff,#38d3e6);
          box-shadow:0 8px 22px rgba(109,124,255,.35), inset 0 1px 0 rgba(255,255,255,.35);
        }
        .ag-logo--sm{width:26px;height:26px;border-radius:8px;box-shadow:none;display:none}
        .ag-nav{display:flex;flex-direction:column;gap:6px;margin-top:12px}
        .ag-nav__btn{
          width:44px;height:44px;border-radius:13px;border:1px solid transparent;background:transparent;
          color:var(--dim);display:grid;place-items:center;cursor:pointer;transition:all .16s ease;
        }
        .ag-nav__btn:hover{color:var(--text);background:rgba(255,255,255,.05)}
        .ag-nav__btn.is-active{
          color:#fff;border-color:rgba(109,124,255,.45);
          background:linear-gradient(160deg,rgba(109,124,255,.28),rgba(56,211,230,.10));
          box-shadow:0 6px 16px rgba(109,124,255,.18);
        }

        .ag-main{flex:1;display:flex;flex-direction:column;min-width:0;min-height:0}
        .ag-topbar{
          height:62px;flex-shrink:0;display:flex;align-items:center;gap:14px;padding:0 20px;
          border-bottom:1px solid var(--line);background:rgba(9,11,16,.45);backdrop-filter:blur(14px);
        }
        .ag-brand{display:flex;align-items:center;gap:9px;min-width:0}
        .ag-brand__name{font-size:14.5px;font-weight:600;letter-spacing:-.015em}
        .ag-brand__ai{
          font-size:9.5px;font-weight:700;letter-spacing:.14em;color:var(--brand-2);
          padding:2px 6px;border-radius:5px;border:1px solid rgba(56,211,230,.28);background:rgba(56,211,230,.10);
        }
        .ag-brand__sep{width:1px;height:16px;background:var(--line-2);margin:0 3px}
        .ag-brand__env{font-size:11.5px;color:var(--dim);white-space:nowrap}
        .ag-tabs{display:none;gap:4px}
        .ag-tab{
          border:1px solid transparent;background:transparent;color:var(--muted);cursor:pointer;
          font-size:12px;font-weight:500;padding:7px 11px;border-radius:9px;font-family:inherit;transition:all .16s ease;
        }
        .ag-tab.is-active{color:var(--text);background:rgba(255,255,255,.07);border-color:var(--line-2)}
        .ag-topbar__right{margin-left:auto;display:flex;align-items:center;gap:8px;min-width:0}

        .ag-chip{
          display:inline-flex;align-items:center;gap:6px;font-size:11px;color:var(--muted);
          padding:5px 10px;border-radius:999px;border:1px solid var(--line);background:rgba(255,255,255,.04);
          white-space:nowrap;cursor:default;
        }
        .ag-chip--quiet{color:var(--dim);background:transparent;font-family:var(--mono);font-size:10px;letter-spacing:.04em}

        .ag-scroll{flex:1;min-height:0;display:flex;flex-direction:column;gap:14px;padding:16px 20px 20px;overflow-y:auto}

        .ag-stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;flex-shrink:0}
        .ag-stat{
          position:relative;padding:14px 15px 13px;border-radius:16px;border:1px solid var(--line);
          background:linear-gradient(180deg,rgba(21,25,38,.85),rgba(12,15,22,.9));
          box-shadow:inset 0 1px 0 rgba(255,255,255,.04);transition:border-color .18s ease, transform .18s ease;
        }
        .ag-stat:hover{border-color:var(--line-2);transform:translateY(-1px)}
        .ag-stat__top{display:flex;align-items:center;justify-content:space-between;gap:8px}
        .ag-stat__label{font-size:10px;font-weight:600;letter-spacing:.1em;text-transform:uppercase;color:var(--dim)}
        .ag-stat__icon{
          width:24px;height:24px;border-radius:8px;display:grid;place-items:center;
          color:var(--muted);background:rgba(255,255,255,.05);border:1px solid var(--line);
        }
        .ag-stat__value{
          margin-top:9px;font-size:26px;font-weight:600;letter-spacing:-.03em;line-height:1.1;
          font-variant-numeric:tabular-nums;color:#f3f6fc;display:flex;align-items:center;min-height:30px;
        }
        .ag-stat__sub{margin-top:3px;font-size:11px;color:var(--dim)}

        .ag-body{display:grid;grid-template-columns:minmax(0,1fr) 396px;gap:14px;flex:1;min-height:560px;align-items:stretch}
        .ag-body--single{grid-template-columns:minmax(0,1fr);min-height:0}

        .ag-panel{
          display:flex;flex-direction:column;min-width:0;min-height:0;overflow:hidden;
          border:1px solid var(--line);border-radius:18px;
          background:linear-gradient(180deg,rgba(18,22,32,.92),rgba(11,14,20,.94));
          box-shadow:0 20px 50px rgba(0,0,0,.28);
        }
        .ag-panel__head{
          display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
          padding:14px 16px;border-bottom:1px solid var(--line);flex-shrink:0;
        }
        .ag-panel__title{margin:0;font-size:13.5px;font-weight:600;letter-spacing:-.01em;color:#f1f4fb}
        .ag-panel__hint{margin:3px 0 0;font-size:11px;color:var(--dim)}

        .ag-legend{display:flex;gap:12px;flex-wrap:wrap}
        .ag-legend__item{display:inline-flex;align-items:center;gap:5px;font-size:10.5px;color:var(--muted)}
        .ag-legend__dot{width:6px;height:6px;border-radius:2px;display:inline-block}

        .ag-canvas{position:relative;flex:1;min-height:440px;background:
          radial-gradient(700px 380px at 50% 0%, rgba(109,124,255,.07), transparent 70%);}
        .ag-canvas .react-flow{height:100%}
        .ag-canvas .react-flow__controls{
          box-shadow:none;border:1px solid var(--line);border-radius:11px;overflow:hidden;margin:12px;
          background:rgba(15,18,26,.9);backdrop-filter:blur(8px);
        }
        .ag-canvas .react-flow__controls button{
          background:transparent;border:none;border-bottom:1px solid var(--line);color:var(--muted);
          width:26px;height:26px;
        }
        .ag-canvas .react-flow__controls button:last-child{border-bottom:none}
        .ag-canvas .react-flow__controls button:hover{background:rgba(255,255,255,.06);color:var(--text)}
        .ag-canvas .react-flow__controls button svg{fill:currentColor}

        .ag-fab{
          position:absolute;bottom:18px;left:50%;transform:translateX(-50%);z-index:5;
          display:inline-flex;align-items:center;gap:7px;padding:10px 18px;border-radius:999px;
          border:1px solid rgba(255,255,255,.16);cursor:pointer;font-family:inherit;
          font-size:12px;font-weight:600;color:#fff;
          background:linear-gradient(135deg,#6d7cff,#4aa8ff 55%,#38d3e6);
          box-shadow:0 12px 30px rgba(74,120,255,.35), inset 0 1px 0 rgba(255,255,255,.35);
          transition:transform .16s ease, box-shadow .16s ease;
        }
        .ag-fab:hover{transform:translateX(-50%) translateY(-1px);box-shadow:0 16px 36px rgba(74,120,255,.45)}
        .ag-fab:disabled{opacity:.7;cursor:progress}

        .ag-node{
          min-width:184px;max-width:226px;padding:10px 12px 11px;border-radius:13px;cursor:pointer;
          background:linear-gradient(180deg,rgba(24,28,40,.98),rgba(15,18,26,.98));
          border:1px solid rgba(255,255,255,.08);border-left:2px solid var(--accent);
          box-shadow:0 10px 26px rgba(0,0,0,.38);transition:border-color .16s ease, box-shadow .16s ease, transform .16s ease;
          font-family:inherit;
        }
        .ag-node:hover{border-color:rgba(255,255,255,.18);transform:translateY(-1px)}
        .ag-node.is-selected{
          border-color:var(--accent);
          box-shadow:0 0 0 3px rgba(109,124,255,.22), 0 14px 30px rgba(0,0,0,.45);
        }
        .ag-node__row{display:flex;align-items:flex-start;gap:9px}
        .ag-node__icon{
          width:24px;height:24px;border-radius:8px;display:grid;place-items:center;flex-shrink:0;
          color:var(--accent);background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.07);
        }
        .ag-node__text{min-width:0}
        .ag-node__title{
          font-size:12px;font-weight:600;letter-spacing:-.01em;color:#eef2fa;
          white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
        }
        .ag-node__sub{font-size:10.5px;color:var(--muted);margin-top:2px;line-height:1.35}
        .ag-node__meta{font-family:var(--mono);font-size:9.5px;color:var(--dim);margin-top:6px;letter-spacing:.02em}
        .ag-node__tags{display:flex;gap:5px;flex-wrap:wrap;margin-top:7px}
        .ag-node .react-flow__handle{opacity:0;transition:opacity .15s ease}
        .ag-node:hover .react-flow__handle{opacity:1}
        .ag-tag{
          font-size:8.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;
          padding:2px 6px;border-radius:5px;border:1px solid rgba(255,255,255,.1);
          color:var(--muted);background:rgba(255,255,255,.04);white-space:nowrap;
        }
        .ag-tag--warn{color:#ffb057;border-color:rgba(255,166,61,.3);background:rgba(255,166,61,.12)}
        .ag-tag--crit{color:#ff8394;border-color:rgba(255,95,116,.32);background:rgba(255,95,116,.12)}
        .ag-tag--sensitive{color:#d8b4fe;border-color:rgba(192,132,252,.3);background:rgba(192,132,252,.12)}
        .ag-edge-label{font-family:var(--mono);font-size:8px;font-weight:600;letter-spacing:.14em}

        .ag-composer{padding:14px 16px;border-bottom:1px solid var(--line);flex-shrink:0}
        .ag-input{
          width:100%;resize:none;font-family:inherit;font-size:12.5px;line-height:1.55;color:var(--text);
          background:rgba(8,10,15,.75);border:1px solid var(--line-2);border-radius:12px;
          padding:11px 12px;outline:none;transition:border-color .16s ease, box-shadow .16s ease;
        }
        .ag-input::placeholder{color:var(--dim)}
        .ag-input:focus{border-color:rgba(109,124,255,.65);box-shadow:0 0 0 3px rgba(109,124,255,.18)}
        .ag-btn{
          display:inline-flex;align-items:center;justify-content:center;gap:7px;width:100%;margin-top:10px;
          padding:10px 14px;border-radius:11px;border:1px solid transparent;cursor:pointer;
          font-family:inherit;font-size:12.5px;font-weight:600;color:#fff;transition:all .16s ease;
        }
        .ag-btn--primary{
          background:linear-gradient(135deg,#6d7cff,#4aa8ff 60%,#38d3e6);
          box-shadow:0 10px 24px rgba(74,120,255,.28), inset 0 1px 0 rgba(255,255,255,.3);
        }
        .ag-btn--primary:hover{box-shadow:0 14px 30px rgba(74,120,255,.38)}
        .ag-btn:disabled{opacity:.72;cursor:progress}
        .ag-examples{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
        .ag-example{
          max-width:100%;text-align:left;font-family:inherit;font-size:10.5px;line-height:1.4;color:var(--muted);
          padding:5px 9px;border-radius:8px;border:1px solid var(--line);background:rgba(255,255,255,.03);
          cursor:pointer;transition:all .15s ease;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%;
        }
        .ag-example:hover{color:var(--text);border-color:var(--line-2);background:rgba(255,255,255,.06)}
        .ag-example.is-active{color:#cdd6ff;border-color:rgba(109,124,255,.45);background:rgba(109,124,255,.12)}

        .ag-results{flex:1;min-height:0;overflow-y:auto;padding:14px 16px 18px}
        .ag-result{display:flex;flex-direction:column;gap:12px;animation:agFade .28s ease both}
        @keyframes agFade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}

        .ag-verdict{
          display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
          padding:11px 13px;border-radius:13px;border:1px solid;
        }
        .ag-verdict__left{display:flex;align-items:center;gap:9px;min-width:0}
        .ag-verdict__text{font-size:12px;color:var(--text);font-weight:500}
        .ag-verdict__meta{font-family:var(--mono);font-size:10.5px;color:var(--dim);letter-spacing:.04em}
        .ag-source{margin:-4px 0 0;font-size:10px;color:var(--dim);line-height:1.5}

        .ag-risk{
          display:inline-flex;align-items:center;gap:5px;border:1px solid;border-radius:6px;
          padding:3px 8px;font-family:var(--mono);font-size:9.5px;font-weight:700;letter-spacing:.1em;
        }
        .ag-risk--lg{padding:5px 10px;font-size:11px;border-radius:7px}
        .ag-risk__dot{width:5px;height:5px;border-radius:50%;flex-shrink:0}

        .ag-block{display:flex;flex-direction:column;gap:7px}
        .ag-block__label{
          font-size:9.5px;font-weight:700;letter-spacing:.11em;text-transform:uppercase;color:var(--dim);
        }
        .ag-block__body{
          margin:0;font-size:12px;line-height:1.65;color:#c3cbdc;
          padding:11px 12px;border-radius:12px;border:1px solid var(--line);background:rgba(255,255,255,.028);
        }

        .ag-paths{display:flex;flex-direction:column;gap:7px}
        .ag-path{
          display:flex;gap:9px;padding:9px 11px;border-radius:11px;
          border:1px solid var(--line);background:rgba(255,255,255,.028);
        }
        .ag-path__index{
          width:19px;height:19px;flex-shrink:0;border-radius:6px;display:grid;place-items:center;
          font-family:var(--mono);font-size:9.5px;font-weight:700;color:#cdd6ff;
          background:rgba(109,124,255,.16);border:1px solid rgba(109,124,255,.32);
        }
        .ag-hops{display:flex;flex-wrap:wrap;align-items:center;gap:5px;min-width:0}
        .ag-hops__item{display:inline-flex;align-items:center;gap:5px}
        .ag-hops__arrow{color:var(--dim);display:inline-flex}
        .ag-hop{
          display:inline-flex;align-items:center;gap:5px;font-size:10.5px;color:#c8d0e2;
          padding:2px 7px;border-radius:6px;border:1px solid var(--line);background:rgba(255,255,255,.04);
          white-space:nowrap;
        }
        .ag-hop--cve{color:#ffb057;border-color:rgba(255,166,61,.26);background:rgba(255,166,61,.10)}
        .ag-hop__cve{font-family:var(--mono);font-size:9px;color:rgba(255,176,87,.8)}

        .ag-recs{display:flex;flex-direction:column;gap:7px}
        .ag-rec{
          display:flex;align-items:flex-start;gap:9px;padding:9px 11px;border-radius:11px;
          border:1px solid var(--line);background:rgba(255,255,255,.028);
        }
        .ag-rec__check{
          width:18px;height:18px;flex-shrink:0;border-radius:6px;display:grid;place-items:center;
          color:#3ddc97;background:rgba(61,220,151,.12);border:1px solid rgba(61,220,151,.28);
        }
        .ag-rec__text{margin:0;font-size:11.5px;line-height:1.55;color:#c3cbdc;flex:1;min-width:0}
        .ag-rec__effort{
          flex-shrink:0;font-family:var(--mono);font-size:8.5px;font-weight:700;letter-spacing:.08em;
          color:var(--dim);padding:2px 6px;border-radius:5px;border:1px solid var(--line);
        }

        .ag-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px}
        .ag-metric{
          display:flex;flex-direction:column;gap:4px;padding:9px 10px;border-radius:11px;
          border:1px solid var(--line);background:rgba(255,255,255,.028);
        }
        .ag-metric__label{font-size:8.5px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--dim)}
        .ag-metric__value{font-size:15px;font-weight:700;font-family:var(--mono);letter-spacing:-.02em}

        .ag-empty{display:flex;flex-direction:column;align-items:center;text-align:center;gap:8px;padding:34px 18px}
        .ag-empty__icon{
          width:42px;height:42px;border-radius:13px;display:grid;place-items:center;color:var(--brand);
          background:rgba(109,124,255,.12);border:1px solid rgba(109,124,255,.25);
        }
        .ag-empty__title{margin:0;font-size:12.5px;font-weight:600;color:var(--text)}
        .ag-empty__text{margin:0;font-size:11.5px;line-height:1.6;color:var(--dim);max-width:260px}

        .ag-skeleton{display:flex;flex-direction:column;gap:10px;padding:6px 0}
        .ag-skeleton__bar{
          height:13px;border-radius:7px;background:linear-gradient(90deg,rgba(255,255,255,.05),rgba(255,255,255,.11),rgba(255,255,255,.05));
          background-size:200% 100%;animation:agShimmer 1.2s linear infinite;
        }
        @keyframes agShimmer{from{background-position:200% 0}to{background-position:-200% 0}}
        .ag-spinner{
          width:12px;height:12px;border-radius:50%;border:2px solid rgba(255,255,255,.35);
          border-top-color:#fff;animation:agSpin .7s linear infinite;
        }
        @keyframes agSpin{to{transform:rotate(360deg)}}

        .ag-table{display:flex;flex-direction:column;padding:10px}
        .ag-row{
          display:grid;grid-template-columns:28px minmax(0,1fr) 72px 88px 84px;align-items:center;gap:12px;
          padding:11px 12px;border-radius:12px;border:1px solid transparent;transition:all .15s ease;
        }
        .ag-row + .ag-row{margin-top:2px}
        .ag-row:hover{background:rgba(255,255,255,.035);border-color:var(--line)}
        .ag-row__icon{
          width:28px;height:28px;border-radius:9px;display:grid;place-items:center;color:var(--muted);
          background:rgba(255,255,255,.05);border:1px solid var(--line);
        }
        .ag-row__main{min-width:0}
        .ag-row__name{font-size:12.5px;font-weight:600;color:#eef2fa;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
        .ag-row__sub{font-size:10.5px;color:var(--dim);margin-top:2px}
        .ag-row__cell{display:flex;flex-direction:column;gap:2px}
        .ag-row__cell-label{font-size:8.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--dim)}
        .ag-row__cell-value{font-family:var(--mono);font-size:12px;font-weight:600;color:#dbe2f0;font-variant-numeric:tabular-nums}

        @media (max-width:1180px){
          .ag-body{grid-template-columns:minmax(0,1fr) 340px}
          .ag-stats{grid-template-columns:repeat(3,minmax(0,1fr))}
        }
        @media (max-width:940px){
          .ag-root{height:auto;min-height:100dvh;overflow:visible}
          .ag-main{min-height:0}
          .ag-rail{display:none}
          .ag-logo--sm{display:grid}
          .ag-tabs{display:flex;overflow-x:auto;scrollbar-width:none}
          .ag-tabs::-webkit-scrollbar{display:none}
          .ag-topbar{height:auto;flex-wrap:wrap;gap:10px;padding:12px 16px}
          .ag-topbar__right{order:3;width:100%;margin-left:0}
          .ag-scroll{overflow:visible;padding:14px 16px 24px}
          .ag-body{grid-template-columns:minmax(0,1fr);min-height:0}
          .ag-body--single{grid-template-columns:minmax(0,1fr)}
          .ag-panel--graph{min-height:520px}
          .ag-results{overflow:visible}
        }
        @media (max-width:680px){
          .ag-stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
          .ag-stat:last-child{grid-column:1 / -1}
          .ag-stat__value{font-size:23px}
          .ag-brand__name{font-size:13.5px}
          .ag-chip{font-size:10px;padding:4px 9px}
          .ag-row{grid-template-columns:26px minmax(0,1fr) 76px;gap:9px}
          .ag-row__cell{display:none}
          .ag-canvas{min-height:380px}
          .ag-panel--graph{min-height:440px}
          .ag-example{white-space:normal}
        }
        @media (prefers-reduced-motion: reduce){
          .ag-root *{animation-duration:.01ms !important;transition-duration:.01ms !important}
        }
      `}</style>
    </div>
  );
}
