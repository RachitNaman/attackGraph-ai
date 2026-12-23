// Attack-path analysis over the demo's sample graph.
//
// This runs entirely in the browser: it reads the seeded graph that the
// dashboard draws, enumerates reachable attack paths, scores them from the CVSS
// values on those paths, and derives remediation from the CVEs it actually
// found. No backend, no API key, no network call.
//
// The full pipeline (FastAPI + Neo4j + Qdrant + LangGraph + Gemini) lives in
// backend/ and is not part of the demo deployment. See the README.

const MAX_HOPS = 8;
const TRAVERSAL_LABELS = new Set(["CONNECTS_TO", "RUNS", "CAN_ACCESS"]);

function buildGraph(nodes, edges) {
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const vulnsByHost = new Map(); // hostId -> [vulnNode]
  const vulnHost = new Map(); // vulnId -> hostId
  const out = new Map(); // hostId -> [{ to, label }]

  // Vulnerabilities first, so ESCALATES_TO (vuln -> account) can be attributed
  // to the host that carries the vulnerability.
  for (const e of edges) {
    if (e.data?.label !== "HAS_VULN") continue;
    vulnHost.set(e.target, e.source);
    const vuln = nodeById.get(e.target);
    if (!vuln) continue;
    const list = vulnsByHost.get(e.source) || [];
    list.push(vuln);
    vulnsByHost.set(e.source, list);
  }

  for (const e of edges) {
    const label = e.data?.label;
    let from = null;
    if (TRAVERSAL_LABELS.has(label)) from = e.source;
    else if (label === "ESCALATES_TO") from = vulnHost.get(e.source);
    else continue;
    if (!from || !nodeById.has(e.target)) continue;
    const list = out.get(from) || [];
    list.push({ to: e.target, label });
    out.set(from, list);
  }

  return { nodeById, vulnsByHost, out };
}

function findPaths(out, start, targets, maxHops) {
  const results = [];
  const targetSet = new Set(targets);

  const walk = (node, path, seen) => {
    if (path.length > maxHops + 1) return;
    if (targetSet.has(node) && path.length > 1) {
      results.push(path.slice());
      return;
    }
    for (const edge of out.get(node) || []) {
      if (seen.has(edge.to)) continue;
      seen.add(edge.to);
      path.push(edge.to);
      walk(edge.to, path, seen);
      path.pop();
      seen.delete(edge.to);
    }
  };

  walk(start, [start], new Set([start]));
  return results;
}

function vulnsUsedOnPath(path, vulnsByHost) {
  // A host on the path has to be compromised to be crossed, so the vuln that
  // matters at each hop is the most severe exploitable one available there.
  const used = [];
  for (const id of path) {
    const exploitable = (vulnsByHost.get(id) || [])
      .filter((v) => v.data?.exploitable)
      .sort((a, b) => (b.data?.cvss || 0) - (a.data?.cvss || 0));
    if (!exploitable.length) continue;
    used.push({ hostId: id, vuln: exploitable[0], others: exploitable.slice(1) });
  }
  return used;
}

function summarisePath(path, nodeById, vulnsByHost) {
  return path
    .map((id) => {
      const node = nodeById.get(id);
      const label = node?.data?.label || id;
      const vulns = (vulnsByHost.get(id) || [])
        .filter((v) => v.data?.exploitable)
        .sort((a, b) => (b.data?.cvss || 0) - (a.data?.cvss || 0));
      return vulns.length ? `${label} (${vulns[0].data.label})` : label;
    })
    .join(" \u2192 ");
}

function riskFor({ reachesDatabase, reachesAdmin, maxCvss }) {
  if (reachesDatabase && reachesAdmin && maxCvss >= 9) return "CRITICAL";
  if (reachesDatabase || reachesAdmin || maxCvss >= 9) return "HIGH";
  if (maxCvss >= 7) return "MEDIUM";
  return "LOW";
}

function pickTargets(query, nodeById, startId) {
  const q = query.toLowerCase();
  const databaseIds = [...nodeById.values()]
    .filter((n) => n.type === "databaseNode")
    .map((n) => n.id);
  const adminIds = [...nodeById.values()]
    .filter((n) => n.type === "userNode" && n.data?.is_admin)
    .map((n) => n.id);

  if (/root|privilege|escalat|admin/.test(q) && adminIds.length) {
    return { targets: adminIds, intent: "admin" };
  }

  // "What is the blast radius if <host> is compromised?" - start where the
  // query says the attacker already is.
  const named = [...nodeById.values()].find(
    (n) => n.id !== startId && n.data?.label && q.includes(String(n.data.label).toLowerCase())
  );
  if (named && /blast|compromis|reachable|from/.test(q)) {
    return { targets: [...databaseIds, ...adminIds], intent: "blast", startOverride: named.id };
  }

  if (databaseIds.length) return { targets: databaseIds, intent: "database" };
  return { targets: [...adminIds], intent: "admin" };
}

export function analyzeSampleGraph({ nodes, edges, query = "" }) {
  const started = Date.now();
  const { nodeById, vulnsByHost, out } = buildGraph(nodes, edges);

  const entry = [...nodeById.values()].find((n) => n.data?.type === "internet");
  const startId = entry ? entry.id : nodes[0]?.id;
  const { targets, intent, startOverride } = pickTargets(query, nodeById, startId);
  const from = startOverride || startId;

  const rawPaths = startId ? findPaths(out, from, targets, MAX_HOPS) : [];

  const paths = rawPaths
    .map((path) => {
      const used = vulnsUsedOnPath(path, vulnsByHost);
      const vulns = used.map((u) => u.vuln);
      const maxCvss = vulns.reduce((m, v) => Math.max(m, v.data?.cvss || 0), 0);
      const lastNode = nodeById.get(path[path.length - 1]);
      return {
        path,
        used,
        vulns,
        maxCvss,
        reachesDatabase: lastNode?.type === "databaseNode",
        reachesAdmin: lastNode?.type === "userNode" && lastNode.data?.is_admin,
      };
    })
    .sort((a, b) => a.path.length - b.path.length || b.maxCvss - a.maxCvss);

  const highestCvss = paths.reduce((m, p) => Math.max(m, p.maxCvss), 0);
  const reachesDatabase = paths.some((p) => p.reachesDatabase);
  const reachesAdmin = paths.some((p) => p.reachesAdmin);
  const hasPublicExploit = paths.some((p) => p.vulns.some((v) => v.data?.exploitable));
  const riskLevel = paths.length ? riskFor({ reachesDatabase, reachesAdmin, maxCvss: highestCvss }) : "LOW";

  const pathSummaries = paths.map((p) => summarisePath(p.path, nodeById, vulnsByHost));

  // Remediation: a host on a path has to be compromised to be crossed, so
  // patching every exploitable CVE on that host is what removes the path.
  const hostHits = new Map();
  for (const p of paths) {
    for (const hit of p.used) {
      const node = nodeById.get(hit.hostId);
      const entry = hostHits.get(hit.hostId) || {
        host: node?.data?.label || hit.hostId,
        vulns: [],
        count: 0,
      };
      for (const vuln of [hit.vuln, ...hit.others]) {
        if (!entry.vulns.some((v) => v.label === vuln.data?.label)) {
          entry.vulns.push({ label: vuln.data?.label, sub: vuln.data?.sub, cvss: vuln.data?.cvss || 0 });
        }
      }
      entry.count += 1;
      hostHits.set(hit.hostId, entry);
    }
  }

  const recommendations = [...hostHits.values()]
    .sort((a, b) => b.count - a.count || Math.max(...b.vulns.map((v) => v.cvss)) - Math.max(...a.vulns.map((v) => v.cvss)))
    .map((hit) => {
      const list = hit.vulns
        .sort((a, b) => b.cvss - a.cvss)
        .map((v) => `${v.label}${v.sub ? ` ${v.sub.split(" \u00b7 ")[0]}` : ""} (CVSS ${v.cvss.toFixed(1)})`)
        .join(", ");
      const verb = hit.vulns.length > 1 ? "Patch all exploitable CVEs on" : "Patch";
      return {
        text: `${verb} ${hit.host}: ${list}. That host sits on ${hit.count} of ${paths.length} path${paths.length === 1 ? "" : "s"}`,
        effort: "LOW",
      };
    });

  const crossesDmz = paths.some((p) =>
    p.path.some((id, i) => {
      if (i === 0) return false;
      const prev = nodeById.get(p.path[i - 1]);
      const node = nodeById.get(id);
      return prev?.type === "hostNode" && node?.type === "hostNode";
    })
  );
  if (crossesDmz) {
    recommendations.push({
      text: "Segment the internal tier from the DMZ so a compromised internet-facing host cannot open connections to internal servers",
      effort: "MEDIUM",
    });
  }
  if (reachesAdmin) {
    recommendations.push({
      text: "Restrict the admin account reachable from the internal tier (limit root logins, remove passwordless escalation)",
      effort: "MEDIUM",
    });
  }

  const targetLabels = targets.map((id) => nodeById.get(id)?.data?.label || id).join(" or ");
  const sourceLabel = nodeById.get(from)?.data?.label || from;
  let executiveSummary;
  if (!paths.length) {
    executiveSummary = `No path from ${sourceLabel} to ${targetLabels} was found within ${MAX_HOPS} hops on the sample graph.`;
  } else {
    const best = paths[0];
    const bestVulns = best.vulns.map((v) => `${v.data.label} (CVSS ${Number(v.data.cvss).toFixed(1)})`);
    executiveSummary =
      `${paths.length} attack path${paths.length === 1 ? "" : "s"} from ${sourceLabel} to ${targetLabels} in the sample graph. ` +
      `The shortest runs ${summarisePath(best.path, nodeById, vulnsByHost)}` +
      (bestVulns.length ? `, using ${bestVulns.join(" and ")}` : "") +
      `. ` +
      (hostHits.size
        ? `Patching ${[...hostHits.values()].sort((a, b) => b.count - a.count)[0].host} removes the most paths.`
        : "");
  }

  return {
    session_id: "sample-graph",
    query,
    mode: "sample-graph",
    risk_level: riskLevel,
    executive_summary: executiveSummary,
    path_summaries: pathSummaries,
    recommendations: recommendations.slice(0, 4).map((r, i) => `[P${i + 1}] ${r.text} (Effort: ${r.effort})`),
    total_paths_found: paths.length,
    highest_cvss: highestCvss,
    has_public_exploit: hasPublicExploit,
    immediate_action_required: riskLevel === "CRITICAL" || riskLevel === "HIGH",
    duration_ms: Math.max(1, Date.now() - started),
    intent,
    error: null,
  };
}
