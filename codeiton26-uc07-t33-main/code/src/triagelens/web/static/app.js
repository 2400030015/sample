/* TriageLens client-side controller (offline vanilla JS, zero external dependencies). */

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(message, isError = false) {
  const container = document.getElementById("toastContainer");
  if (!container) return;
  const el = document.createElement("div");
  el.className = "toast" + (isError ? " toast-error" : "");
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 4200);
}

/* ---------------- Analysis Triggers & Live Batch Polling ---------------- */

async function analyzeOne(findingId, btn) {
  const orig = btn ? btn.textContent : "";
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Analyzing...";
  }
  try {
    const resp = await fetch(`/api/findings/${encodeURIComponent(findingId)}/analyze`, { method: "POST" });
    if (!resp.ok) {
      const err = await resp.text();
      showToast("Analysis failed: " + err, true);
      return;
    }
    window.location.reload();
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }
}

function _formatRecChip(rec) {
  if (!rec) return '<span class="muted">—</span>';
  if (rec === "LIKELY_FALSE_POSITIVE") return '<span class="chip chip-fp">LIKELY_FALSE_POSITIVE</span>';
  if (rec === "NEEDS_MORE_EVIDENCE") return '<span class="chip chip-nme">NEEDS_MORE_EVIDENCE</span>';
  return '<span class="chip chip-valid">LIKELY_VALID_DEFECT</span>';
}

function _shortLabel(val) {
  if (val === "LIKELY_FALSE_POSITIVE") return "FP";
  if (val === "LIKELY_VALID_DEFECT") return "VALID";
  if (val === "NEEDS_MORE_EVIDENCE") return "NEEDS MORE";
  if (val === "NEEDS_FURTHER_REVIEW") return "NEEDS REVIEW";
  return val || "—";
}

function _updateDashboardRow(f) {
  const row = document.querySelector(`#findingsTable tbody tr[data-finding-id="${CSS.escape(f.finding_id)}"]`);
  if (!row) return;

  const statusCell = row.querySelector(".col-status");
  if (statusCell) {
    if (f.status === "IN_PROGRESS") {
      statusCell.innerHTML = '<span class="chip chip-nme"><span class="spinner"></span> IN_PROGRESS</span>';
    } else {
      statusCell.innerHTML = `<span class="chip chip-neutral">${escapeHtml(f.status)}</span>`;
    }
  }

  const recCell = row.querySelector(".col-rec");
  if (recCell) {
    recCell.innerHTML = _formatRecChip(f.ai_recommendation);
  }

  const scoresCell = row.querySelector(".col-scores");
  if (scoresCell) {
    if (f.fp_score !== null && f.fp_score !== undefined) {
      scoresCell.setAttribute("data-sort-val", String(f.fp_score));
      scoresCell.innerHTML = `<strong>${Number(f.fp_score)}</strong> / ${Number(f.ref_score)}`;
    } else {
      scoresCell.setAttribute("data-sort-val", "-1");
      scoresCell.innerHTML = "";
    }
  }

  const confCell = row.querySelector(".col-conf");
  if (confCell) {
    if (f.ai_confidence !== null && f.ai_confidence !== undefined) {
      confCell.setAttribute("data-sort-val", String(f.ai_confidence));
      confCell.textContent = Number(f.ai_confidence).toFixed(2);
    } else {
      confCell.setAttribute("data-sort-val", "-1");
      confCell.textContent = "";
    }
  }

  const dispCell = row.querySelector(".col-disp");
  if (dispCell) {
    if (f.final_disposition) {
      const revHtml = f.reviewer ? ` <span class="muted" style="font-size:11px">(${escapeHtml(f.reviewer)})</span>` : "";
      if (f.ai_recommendation && f.final_disposition !== f.ai_recommendation) {
        dispCell.innerHTML =
          `<div class="disp-override-line"><span class="muted">AI: ${escapeHtml(_shortLabel(f.ai_recommendation))}</span>` +
          ` &rarr; <strong>Human: ${escapeHtml(_shortLabel(f.final_disposition))}</strong>` +
          ` <span class="chip chip-nme" style="margin-left:4px;">overridden</span></div>` +
          revHtml;
      } else {
        dispCell.innerHTML = `<strong>${escapeHtml(f.final_disposition)}</strong>${revHtml}`;
      }
    } else {
      dispCell.innerHTML = '<span class="muted">—</span>';
    }
  }
}

function _updateSummaryCards(summary) {
  if (!summary) return;
  const byStatus = summary.by_status || {};
  const byRec = summary.by_recommendation || {};
  const setTxt = (id, v) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(v);
  };
  setTxt("statTotal", summary.total ?? 0);
  setTxt(
    "statTotalSub",
    `Pending review: ${byStatus.HUMAN_REVIEW_PENDING || 0} · Reviewed: ${byStatus.REVIEWED || 0}`
  );
  setTxt("statFP", byRec.LIKELY_FALSE_POSITIVE || 0);
  setTxt("statNME", byRec.NEEDS_MORE_EVIDENCE || 0);
  setTxt("statValid", byRec.LIKELY_VALID_DEFECT || 0);
  setTxt("statReviewed", byStatus.REVIEWED || 0);
  renderDashboardCharts(summary);
}

async function _syncDashboardData() {
  const qs = window.location.search || "";
  const [fResp, sResp] = await Promise.all([
    fetch("/api/findings" + qs),
    fetch("/api/summary"),
  ]);
  if (fResp.ok) {
    const rows = await fResp.json();
    rows.forEach(_updateDashboardRow);
  }
  if (sResp.ok) {
    const summary = await sResp.json();
    _updateSummaryCards(summary);
  }
}

async function analyzeAll() {
  const btn = document.getElementById("analyzeAllBtn");
  const statusEl = document.getElementById("progressStatus");
  const barEl = document.getElementById("progressFill");
  if (btn) btn.disabled = true;

  const startMs = performance.now();
  const startResp = await fetch("/api/findings/analyze-all", { method: "POST" });
  const startData = startResp.ok ? await startResp.json() : { started: false };
  if (!startData.started && startData.message) {
    showToast(startData.message);
  }

  let finished = false;
  const tick = async () => {
    if (finished) return;
    try {
      const pResp = await fetch("/api/progress");
      if (!pResp.ok) return;
      const data = await pResp.json();
      const pct = data.total > 0 ? Math.round((data.completed / data.total) * 100) : 100;
      if (barEl) barEl.style.width = pct + "%";
      if (statusEl) {
        statusEl.textContent = data.running
          ? `${data.completed}/${data.total} (${data.current || "running"})`
          : `${data.completed}/${data.total} done`;
      }
      await _syncDashboardData();

      if (!data.running) {
        finished = true;
        clearInterval(poll);
        if (btn) btn.disabled = false;
        const elapsed = data.elapsed_seconds > 0
          ? Number(data.elapsed_seconds).toFixed(1)
          : ((performance.now() - startMs) / 1000).toFixed(1);
        const count = data.total || 0;
        if (count > 0) {
          showToast(`Analysed ${count} finding${count === 1 ? "" : "s"} in ${elapsed} s`);
        } else if (startData.skipped_reviewed > 0) {
          showToast(`Skipped ${startData.skipped_reviewed} already-reviewed finding(s)`);
        }
      }
    } catch (_) {
      /* ignore transient poll error */
    }
  };

  const poll = setInterval(tick, 700);
  setTimeout(tick, 120);
}

async function loadDefaultDataset() {
  const r = await fetch("/api/datasets/load-default", { method: "POST" });
  if (r.ok) window.location.href = "/";
  else showToast("Failed to load default dataset", true);
}

/* ---------------- Dashboard Sorting ---------------- */

const _SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

function sortDashboardTable(colIdx, sortType, thEl) {
  const table = document.getElementById("findingsTable");
  if (!table) return;
  const tbody = table.querySelector("tbody");
  if (!tbody) return;
  const rows = Array.from(tbody.querySelectorAll("tr[data-finding-id]"));
  if (!rows.length) return;

  const isAsc = !thEl.classList.contains("sort-asc");
  table.querySelectorAll("thead th").forEach((th) => {
    th.classList.remove("sort-asc", "sort-desc");
    const ind = th.querySelector(".sort-ind");
    if (ind) ind.innerHTML = "&#x2195;";
  });
  thEl.classList.add(isAsc ? "sort-asc" : "sort-desc");
  const activeInd = thEl.querySelector(".sort-ind");
  if (activeInd) activeInd.innerHTML = isAsc ? "&#x25B2;" : "&#x25BC;";

  const valOf = (tr) => {
    const td = tr.children[colIdx];
    if (!td) return "";
    const raw = td.getAttribute("data-sort-val") ?? td.textContent.trim();
    if (sortType === "severity") {
      return _SEV_RANK[raw.toUpperCase()] ?? 9;
    }
    if (sortType === "cwe") {
      const n = parseInt(raw.replace(/\D+/g, ""), 10);
      return Number.isNaN(n) ? 99999 : n;
    }
    if (sortType === "num") {
      const n = parseFloat(raw);
      return Number.isNaN(n) ? -1 : n;
    }
    return raw.toLowerCase();
  };

  rows.sort((a, b) => {
    const va = valOf(a);
    const vb = valOf(b);
    let cmp = 0;
    if (typeof va === "number" && typeof vb === "number") cmp = va - vb;
    else cmp = String(va).localeCompare(String(vb));
    if (cmp === 0) {
      cmp = (a.dataset.findingId || "").localeCompare(b.dataset.findingId || "");
    }
    return isAsc ? cmp : -cmp;
  });

  rows.forEach((r) => tbody.appendChild(r));
}

/* ---------------- Inline SVG Dashboard Charts ---------------- */

function renderDashboardCharts(summary) {
  const donutHost = document.getElementById("chartRecDonut");
  const barHost = document.getElementById("chartCweBar");
  if (!donutHost || !barHost || !summary) return;

  const total = summary.total || 0;
  const byRec = summary.by_recommendation || {};
  const fp = byRec.LIKELY_FALSE_POSITIVE || 0;
  const nme = byRec.NEEDS_MORE_EVIDENCE || 0;
  const valid = byRec.LIKELY_VALID_DEFECT || 0;
  const unanalysed = Math.max(0, total - (fp + nme + valid));

  const segments = [
    { label: "Likely FP", count: fp, color: "#10b981" },
    { label: "Needs Review", count: nme, color: "#f59e0b" },
    { label: "Likely Valid", count: valid, color: "#ef4444" },
    { label: "Not Analysed", count: unanalysed, color: "#475569" },
  ].filter((s) => s.count > 0 || total === 0);

  const r = 34;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  let arcs = "";
  if (total > 0) {
    segments.forEach((seg) => {
      if (seg.count <= 0) return;
      const len = (seg.count / total) * circ;
      arcs += `<circle cx="44" cy="44" r="${r}" fill="none" stroke="${seg.color}" stroke-width="12" stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 44 44)" />`;
      offset += len;
    });
  } else {
    arcs = `<circle cx="44" cy="44" r="${r}" fill="none" stroke="#334155" stroke-width="12" />`;
  }

  const legendHtml = [
    { label: "Likely FP", count: fp, color: "#10b981" },
    { label: "Needs Review", count: nme, color: "#f59e0b" },
    { label: "Likely Valid", count: valid, color: "#ef4444" },
    ...(unanalysed > 0 ? [{ label: "Not Analysed", count: unanalysed, color: "#475569" }] : []),
  ]
    .map(
      (s) =>
        `<div class="chart-legend-item"><span class="chart-dot" style="background:${s.color}"></span><span>${escapeHtml(s.label)}: <strong>${s.count}</strong></span></div>`
    )
    .join("");

  donutHost.innerHTML =
    `<svg width="88" height="88" viewBox="0 0 88 88" aria-label="Recommendations donut chart">` +
    arcs +
    `<text x="44" y="48" text-anchor="middle" fill="#f1f5f9" font-size="14" font-weight="700">${total}</text></svg>` +
    `<div class="chart-legend">${legendHtml}</div>`;

  // Bar per CWE
  const byCwe = summary.by_cwe || {};
  const entries = Object.entries(byCwe);
  if (!entries.length) {
    barHost.innerHTML = '<span class="muted" style="font-size:12px;">No CWE counts available.</span>';
    return;
  }
  const maxVal = Math.max(...entries.map(([, c]) => c), 1);
  const svgW = Math.max(360, entries.length * 46);
  const svgH = 92;
  const barW = 24;
  const baseY = 66;
  const maxBarH = 50;
  let bars = "";
  entries.forEach(([cwe, count], idx) => {
    const x = 14 + idx * 44;
    const h = Math.max(4, Math.round((count / maxVal) * maxBarH));
    const y = baseY - h;
    bars +=
      `<g>` +
      `<rect x="${x}" y="${y}" width="${barW}" height="${h}" rx="3" fill="#38bdf8" opacity="0.88" />` +
      `<text x="${x + barW / 2}" y="${y - 4}" text-anchor="middle" fill="#e2e8f0" font-size="10" font-weight="700">${count}</text>` +
      `<text x="${x + barW / 2}" y="82" text-anchor="middle" fill="#94a3b8" font-size="9.5">CWE-${escapeHtml(cwe)}</text>` +
      `</g>`;
  });
  barHost.innerHTML = `<svg viewBox="0 0 ${svgW} ${svgH}" style="width:100%;max-width:${svgW}px;height:92px;" aria-label="Findings by CWE chart">${bars}</svg>`;
}

/* ---------------- Evidence Code Drawer ---------------- */

function openEvidenceFromElem(el) {
  const ds = el.dataset;
  openEvidenceCode(ds.findingId, ds.file, Number(ds.start || 1), Number(ds.end || 1));
}

async function openEvidenceCode(findingId, file, startLine, endLine) {
  const backdrop = document.getElementById("codeDrawerBackdrop");
  const titleEl = document.getElementById("drawerTitle");
  const bodyEl = document.getElementById("drawerCode");
  if (!backdrop || !bodyEl) return;

  const sLn = Math.max(1, Number(startLine || 1));
  const eLn = Math.max(sLn, Number(endLine || sLn));
  titleEl.textContent = `${file} (lines ${sLn}–${eLn})`;
  bodyEl.innerHTML = "<div style='padding:12px'>Loading...</div>";
  backdrop.classList.add("open");

  const r = await fetch(`/api/findings/${encodeURIComponent(findingId)}/code/${encodeURIComponent(file)}`);
  if (!r.ok) {
    bodyEl.innerHTML = "<div style='padding:12px;color:#f87171'>Could not load source file.</div>";
    return;
  }
  const data = await r.json();
  const lines = data.lines || [];
  let html = "";
  lines.forEach((txt, idx) => {
    const ln = idx + 1;
    const hl = ln >= sLn && ln <= eLn ? " hl" : "";
    html += `<div class="code-line${hl}"><span class="code-ln">${ln}</span><span class="code-src">${escapeHtml(txt)}</span></div>`;
  });
  bodyEl.innerHTML = html;
  requestAnimationFrame(() => {
    const firstHl = bodyEl.querySelector(".code-line.hl");
    if (firstHl) firstHl.scrollIntoView({ block: "center" });
  });
}

function closeDrawer() {
  const backdrop = document.getElementById("codeDrawerBackdrop");
  if (backdrop) backdrop.classList.remove("open");
}

/* ---------------- Evidence Stance Filter & Copy Question ---------------- */

function filterEvidence(stance, btn) {
  const bar = document.getElementById("evidenceFilterBar");
  if (bar) {
    bar.querySelectorAll(".filter-chip").forEach((c) => c.classList.remove("active"));
    if (btn) btn.classList.add("active");
  }
  document.querySelectorAll("#evidenceTable tbody tr.ev-row").forEach((tr) => {
    const rowStance = tr.getAttribute("data-stance");
    tr.style.display = stance === "all" || rowStance === stance ? "" : "none";
  });
}

async function copyQuestionText(btn) {
  const txt = btn.getAttribute("data-copy-text") || "";
  if (!txt) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
    } else {
      throw new Error("no-clipboard");
    }
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  const prev = btn.textContent;
  btn.textContent = "Copied!";
  showToast("Question copied to clipboard");
  setTimeout(() => {
    btn.textContent = prev;
  }, 1500);
}

/* ---------------- Human Review Controls & Safe Override ---------------- */

let _pendingReviewSubmit = null;

function clearReviewError() {
  const revEl = document.getElementById("reviewerInput");
  const cmtEl = document.getElementById("commentInput");
  if (revEl) revEl.classList.remove("input-error");
  if (cmtEl) cmtEl.classList.remove("input-error");
  ["reviewError", "summaryReviewError"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.hidden = true;
      el.textContent = "";
    }
  });
}

function showReviewError(msg, targetIds = ["reviewError"]) {
  targetIds.forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = msg;
      el.hidden = false;
    }
  });
}

function updateOverrideButtonState() {
  const btn = document.getElementById("overrideSubmitBtn");
  const sel = document.getElementById("overrideSelect");
  const cmt = document.getElementById("commentInput");
  if (!btn || !sel || !cmt) return;
  const ready = sel.value.trim() !== "" && cmt.value.trim() !== "";
  btn.disabled = !ready;
}

function focusOverrideSection() {
  const sec = document.getElementById("sec-review");
  const sel = document.getElementById("overrideSelect");
  if (sec) sec.scrollIntoView({ behavior: "smooth", block: "center" });
  setTimeout(() => {
    if (sel) sel.focus();
  }, 220);
}

function quickReviewAction(findingId, action) {
  const reviewerEl = document.getElementById("reviewerInput");
  const reviewer = (reviewerEl?.value || "").trim();
  if (!reviewer) {
    showReviewError(
      "Reviewer Name is required — please enter your name in Human Review Controls below.",
      ["summaryReviewError", "reviewError"]
    );
    if (reviewerEl) {
      reviewerEl.classList.add("input-error");
      reviewerEl.scrollIntoView({ behavior: "smooth", block: "center" });
      setTimeout(() => reviewerEl.focus(), 200);
    }
    return;
  }
  submitReview(findingId, action);
}

async function submitReview(findingId, action) {
  clearReviewError();
  const reviewerEl = document.getElementById("reviewerInput");
  const commentEl = document.getElementById("commentInput");
  const editedEl = document.getElementById("editedExplanationInput");
  const selectEl = document.getElementById("overrideSelect");

  const reviewer = (reviewerEl?.value || "").trim();
  const comment = (commentEl?.value || "").trim();
  const edited = (editedEl?.value || "").trim();
  const overrideVal = selectEl?.value || "";

  if (!reviewer) {
    showReviewError("Please enter your Reviewer Name before recording a decision.", ["reviewError"]);
    if (reviewerEl) {
      reviewerEl.classList.add("input-error");
      reviewerEl.focus();
    }
    return;
  }

  if (action === "OVERRIDE") {
    if (!overrideVal) {
      showReviewError("Select a target override outcome first.", ["reviewError"]);
      if (selectEl) selectEl.focus();
      return;
    }
    if (!comment) {
      showReviewError("Override requires a mandatory reviewer comment explaining your decision.", ["reviewError"]);
      if (commentEl) {
        commentEl.classList.add("input-error");
        commentEl.focus();
      }
      return;
    }
    const shell = document.querySelector(".walkthrough-shell");
    const currentRec = shell ? shell.getAttribute("data-recommendation") : "";
    if (currentRec === "LIKELY_VALID_DEFECT" && overrideVal === "LIKELY_FALSE_POSITIVE") {
      _pendingReviewSubmit = { findingId, action, reviewer, overrideVal, comment, edited };
      const modal = document.getElementById("overrideConfirmModal");
      if (modal) {
        modal.hidden = false;
        return;
      }
    }
  }

  await _sendReviewRequest({ findingId, action, reviewer, overrideVal, comment, edited });
}

function cancelOverrideModal() {
  _pendingReviewSubmit = null;
  const modal = document.getElementById("overrideConfirmModal");
  if (modal) modal.hidden = true;
}

async function confirmOverrideModal() {
  const data = _pendingReviewSubmit;
  cancelOverrideModal();
  if (data) await _sendReviewRequest(data);
}

async function _sendReviewRequest({ findingId, action, reviewer, overrideVal, comment, edited }) {
  const payload = {
    reviewer,
    action,
    final_disposition: action === "OVERRIDE" ? overrideVal : null,
    comment,
    edited_explanation: edited || null,
  };

  const r = await fetch(`/api/findings/${encodeURIComponent(findingId)}/review`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    let msg = await r.text();
    try {
      const parsed = JSON.parse(msg);
      msg = parsed.detail || msg;
    } catch (_) {
      /* keep raw */
    }
    showReviewError("Review submission error: " + msg, ["reviewError"]);
    return;
  }
  window.location.reload();
}

/* ---------------- Guided Demo Mode ---------------- */

const _DEMO_KEY = "triagelens_demo_seq";

async function startDemoMode() {
  const resp = await fetch("/api/demo-sequence");
  if (!resp.ok) {
    showToast("Could not compute demo sequence", true);
    return;
  }
  const data = await resp.json();
  const seq = data.sequence || [];
  if (!seq.length) {
    showToast("No analysed findings yet — click Analyze All first.");
    return;
  }
  sessionStorage.setItem(_DEMO_KEY, JSON.stringify(seq));
  window.location.href = `/findings/${encodeURIComponent(seq[0].finding_id)}`;
}

function exitDemoMode() {
  sessionStorage.removeItem(_DEMO_KEY);
  const bar = document.getElementById("demoTourBar");
  if (bar) bar.hidden = true;
}

function _initDemoBar() {
  const raw = sessionStorage.getItem(_DEMO_KEY);
  const bar = document.getElementById("demoTourBar");
  if (!raw || !bar) return;
  let seq = [];
  try {
    seq = JSON.parse(raw);
  } catch (_) {
    return;
  }
  if (!Array.isArray(seq) || !seq.length) return;

  const shell = document.querySelector(".walkthrough-shell");
  const curId = shell ? shell.getAttribute("data-finding-id") : "";
  const idx = Math.max(0, seq.findIndex((item) => item.finding_id === curId));
  const curIdx = seq.findIndex((item) => item.finding_id === curId);

  const pillsHtml = seq
    .map((item, i) => {
      const active = i === curIdx ? " active" : "";
      return `<a href="/findings/${encodeURIComponent(item.finding_id)}" class="demo-step-pill${active}">${i + 1}. ${escapeHtml(item.label)} (${escapeHtml(item.finding_id)})</a>`;
    })
    .join("");

  const prevHtml = curIdx > 0
    ? `<a href="/findings/${encodeURIComponent(seq[curIdx - 1].finding_id)}" class="btn btn-sm">&larr; Prev</a>`
    : `<span class="btn btn-sm" style="opacity:0.4;pointer-events:none;">&larr; Prev</span>`;
  const nextHtml = curIdx >= 0 && curIdx + 1 < seq.length
    ? `<a href="/findings/${encodeURIComponent(seq[curIdx + 1].finding_id)}" class="btn btn-sm btn-primary">Next Case &rarr;</a>`
    : curIdx === -1
    ? `<a href="/findings/${encodeURIComponent(seq[0].finding_id)}" class="btn btn-sm btn-primary">Open Step 1 &rarr;</a>`
    : `<span class="chip chip-fp">Demo Complete</span>`;

  bar.innerHTML =
    `<div class="demo-steps"><strong>Guided Demo:</strong> ${pillsHtml}</div>` +
    `<div style="display:flex;gap:8px;align-items:center;">${prevHtml}${nextHtml}<button type="button" class="btn btn-sm" onclick="exitDemoMode()">Exit Demo</button></div>`;
  bar.hidden = false;
}

/* ---------------- Sticky Walkthrough Nav, Shortcuts & Scroll ---------------- */

function _initWalkthroughBehavior() {
  const shell = document.querySelector(".walkthrough-shell");
  if (!shell) return;

  // Scroll highlighted lines into center of primary code viewer
  const primaryViewer = document.getElementById("primaryCodeViewer");
  if (primaryViewer) {
    const hl = primaryViewer.querySelector(".code-line.hl");
    if (hl) {
      primaryViewer.scrollTop = Math.max(0, hl.offsetTop - primaryViewer.clientHeight / 2);
    }
  }

  updateOverrideButtonState();

  // Scroll spy for sticky mini-nav
  const navLinks = Array.from(document.querySelectorAll("#walkthroughNav .wt-nav-link"));
  if (navLinks.length && "IntersectionObserver" in window) {
    const linkById = {};
    navLinks.forEach((a) => {
      linkById[a.getAttribute("data-target")] = a;
    });
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const link = linkById[entry.target.id];
            if (link) {
              navLinks.forEach((a) => a.classList.remove("active"));
              link.classList.add("active");
            }
          }
        });
      },
      { rootMargin: "-20% 0px -65% 0px", threshold: 0.01 }
    );
    navLinks.forEach((a) => {
      const target = document.getElementById(a.getAttribute("data-target"));
      if (target) observer.observe(target);
    });
  }

  // Keyboard shortcuts: a (accept), o (override), j (next finding), k (prev finding)
  document.addEventListener("keydown", (e) => {
    const modal = document.getElementById("overrideConfirmModal");
    if (e.key === "Escape") {
      closeDrawer();
      if (modal && !modal.hidden) cancelOverrideModal();
      return;
    }
    const tag = (e.target && e.target.tagName) || "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (e.target && e.target.isContentEditable)) {
      return;
    }
    if (e.ctrlKey || e.metaKey || e.altKey) return;

    const findingId = shell.getAttribute("data-finding-id");
    const hasRec = Boolean(shell.getAttribute("data-recommendation"));
    if (e.key === "a" && hasRec) {
      e.preventDefault();
      quickReviewAction(findingId, "ACCEPT");
    } else if (e.key === "o" && hasRec) {
      e.preventDefault();
      focusOverrideSection();
    } else if (e.key === "j") {
      const nextId = shell.getAttribute("data-next-id");
      if (nextId) window.location.href = `/findings/${encodeURIComponent(nextId)}`;
    } else if (e.key === "k") {
      const prevId = shell.getAttribute("data-prev-id");
      if (prevId) window.location.href = `/findings/${encodeURIComponent(prevId)}`;
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  _initDemoBar();
  _initWalkthroughBehavior();

  const strip = document.getElementById("chartsStrip");
  if (strip) {
    try {
      const summary = JSON.parse(strip.getAttribute("data-summary") || "{}");
      renderDashboardCharts(summary);
    } catch (_) {
      /* ignore */
    }
  }
});
