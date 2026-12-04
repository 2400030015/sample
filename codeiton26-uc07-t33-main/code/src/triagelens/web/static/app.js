async function analyzeOne(findingId, btn) {
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Analyzing...";
  }
  try {
    const resp = await fetch(`/api/findings/${encodeURIComponent(findingId)}/analyze`, { method: "POST" });
    if (!resp.ok) {
      const err = await resp.text();
      alert("Analysis failed: " + err);
      return;
    }
    window.location.reload();
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function analyzeAll() {
  const btn = document.getElementById("analyzeAllBtn");
  const statusEl = document.getElementById("progressStatus");
  const barEl = document.getElementById("progressFill");
  if (btn) btn.disabled = true;

  await fetch("/api/findings/analyze-all", { method: "POST" });

  const poll = setInterval(async () => {
    const r = await fetch("/api/progress");
    const data = await r.json();
    const pct = data.total > 0 ? Math.round((data.completed / data.total) * 100) : 0;
    if (barEl) barEl.style.width = pct + "%";
    if (statusEl) statusEl.textContent = `${data.completed}/${data.total} (${data.current || "done"})`;
    if (!data.running) {
      clearInterval(poll);
      window.location.reload();
    }
  }, 500);
}

async function loadDefaultDataset() {
  const r = await fetch("/api/datasets/load-default", { method: "POST" });
  if (r.ok) window.location.href = "/";
  else alert("Failed to load default dataset");
}

function openEvidenceFromElem(el) {
  const ds = el.dataset;
  openEvidenceCode(ds.findingId, ds.file, Number(ds.start || 1), Number(ds.end || 1));
}

async function openEvidenceCode(findingId, file, startLine, endLine) {
  const backdrop = document.getElementById("codeDrawerBackdrop");
  const titleEl = document.getElementById("drawerTitle");
  const bodyEl = document.getElementById("drawerCode");
  if (!backdrop || !bodyEl) return;

  titleEl.textContent = `${file} (lines ${startLine}-${endLine})`;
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
    const hl = ln >= startLine && ln <= endLine ? " hl" : "";
    html += `<div class="code-line${hl}"><span class="code-ln">${ln}</span><span class="code-src">${escapeHtml(txt)}</span></div>`;
  });
  bodyEl.innerHTML = html;
  const firstHl = bodyEl.querySelector(".code-line.hl");
  if (firstHl) firstHl.scrollIntoView({ block: "center" });
}

function closeDrawer() {
  const backdrop = document.getElementById("codeDrawerBackdrop");
  if (backdrop) backdrop.classList.remove("open");
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

async function submitReview(findingId, action) {
  const reviewer = (document.getElementById("reviewerInput")?.value || "").trim();
  const comment = (document.getElementById("commentInput")?.value || "").trim();
  const edited = (document.getElementById("editedExplanationInput")?.value || "").trim();
  const overrideVal = document.getElementById("overrideSelect")?.value || "";

  if (!reviewer) {
    alert("Please enter your Reviewer Name before recording a decision.");
    return;
  }
  if (action === "OVERRIDE" && !comment) {
    alert("Override requires a mandatory comment explaining your decision.");
    return;
  }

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
    const msg = await r.text();
    alert("Review submission error: " + msg);
    return;
  }
  window.location.reload();
}
