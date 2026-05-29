const $ = (sel) => document.querySelector(sel);

function toast(message, ok = true) {
  const el = $("#toast");
  el.textContent = message;
  el.className = `toast ${ok ? "ok" : "err"}`;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add("hidden"), 4000);
}

function shortHash(hash) {
  if (!hash || hash.length < 16) return hash || "—";
  return `${hash.slice(0, 8)}…${hash.slice(-8)}`;
}

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function setupDropzone(dropEl, inputEl, nameEl, submitEl, browseBtn) {
  browseBtn.addEventListener("click", () => inputEl.click());

  inputEl.addEventListener("change", () => {
    const file = inputEl.files[0];
    nameEl.textContent = file ? file.name : "";
    submitEl.disabled = !file;
  });

  ["dragenter", "dragover"].forEach((ev) => {
    dropEl.addEventListener(ev, (e) => {
      e.preventDefault();
      dropEl.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((ev) => {
    dropEl.addEventListener(ev, (e) => {
      e.preventDefault();
      dropEl.classList.remove("dragover");
    });
  });

  dropEl.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      const dt = new DataTransfer();
      dt.items.add(file);
      inputEl.files = dt.files;
      nameEl.textContent = file.name;
      submitEl.disabled = false;
    }
  });
}

async function loadDocuments() {
  const tbody = $("#docTableBody");
  try {
    const res = await fetch("/api/documents");
    const data = await res.json();
    const docs = data.documents || [];

    if (!docs.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">No documents yet. Upload one above.</td></tr>';
      return;
    }

    tbody.innerHTML = docs
      .map(
        (d) => `
      <tr data-id="${d.document_id}">
        <td>${escapeHtml(d.original_filename)}</td>
        <td><span class="badge ${d.state === "ACTIVE" ? "active" : "revoked"}">${d.state}</span></td>
        <td><span class="hash" title="${d.content_hash}">${shortHash(d.content_hash)}</span></td>
        <td>${formatTime(d.uploaded_at)}</td>
        <td class="actions">
          <button type="button" class="btn sm" data-action="view" ${d.state !== "ACTIVE" ? "disabled" : ""}>View</button>
          <button type="button" class="btn sm danger" data-action="delete" ${d.state !== "ACTIVE" ? "disabled" : ""}>Revoke</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-action]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.closest("tr").dataset.id;
        if (btn.dataset.action === "view") viewDoc(id);
        else revokeDoc(id);
      });
    });
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">Failed to load documents.</td></tr>';
  }
}

function escapeHtml(s) {
  const div = document.createElement("div");
  div.textContent = s;
  return div.innerHTML;
}

async function viewDoc(id) {
  const res = await fetch(`/api/documents/${id}/view`, { method: "POST" });
  const data = await res.json();
  toast(data.message, data.ok);
  loadAudit();
}

async function revokeDoc(id) {
  if (!confirm("Revoke this document? The file will be removed but audit history is kept.")) return;
  const res = await fetch(`/api/documents/${id}`, { method: "DELETE" });
  const data = await res.json();
  toast(data.message, data.ok);
  loadDocuments();
  loadAudit();
}

async function loadAudit() {
  const tbody = $("#auditTableBody");
  const issuesEl = $("#auditIssues");
  const statusEl = $("#auditStatus");

  try {
    const res = await fetch("/api/audit");
    const data = await res.json();

    statusEl.className = `audit-status ${data.verified ? "ok" : "fail"}`;
    statusEl.innerHTML = data.verified
      ? '<span class="pulse"></span><span>Audit log verified</span>'
      : '<span class="pulse"></span><span>Audit log compromised</span>';

    if (data.issues?.length) {
      issuesEl.classList.remove("hidden");
      issuesEl.innerHTML = `<strong>Integrity issues:</strong><ul>${data.issues.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul>`;
    } else {
      issuesEl.classList.add("hidden");
    }

    const entries = data.entries || [];
    if (!entries.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">No audit entries yet.</td></tr>';
      return;
    }

    tbody.innerHTML = [...entries]
      .reverse()
      .map(
        (e) => `
      <tr>
        <td>${formatTime(e.timestamp)}</td>
        <td><span class="event-${e.event_type.toLowerCase()}">${e.event_type}</span></td>
        <td class="hash" title="${e.document_id || ""}">${e.document_id ? shortHash(e.document_id) : "—"}</td>
        <td><span class="hash" title="${e.prev_hash}">${shortHash(e.prev_hash)}</span></td>
        <td><span class="hash" title="${e.entry_hash}">${shortHash(e.entry_hash)}</span></td>
      </tr>`
      )
      .join("");
  } catch {
    statusEl.className = "audit-status fail";
    statusEl.innerHTML = "<span class='pulse'></span><span>Could not load audit</span>";
  }
}

$("#uploadForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = $("#uploadFile").files[0];
  if (!file) return;

  const fd = new FormData();
  fd.append("file", file);

  const btn = $("#uploadSubmit");
  btn.disabled = true;
  try {
    const res = await fetch("/api/upload", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Upload failed");
    toast(`Uploaded: ${data.document.original_filename}`, true);
    $("#uploadForm").reset();
    $("#uploadFileName").textContent = "";
    loadDocuments();
    loadAudit();
  } catch (err) {
    toast(err.message, false);
  } finally {
    btn.disabled = !$("#uploadFile").files[0];
  }
});

$("#verifyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = $("#verifyFile").files[0];
  if (!file) return;

  const fd = new FormData();
  fd.append("file", file);
  const resultEl = $("#verifyResult");

  try {
    const res = await fetch("/api/verify", { method: "POST", body: fd });
    const data = await res.json();
    resultEl.classList.remove("hidden", "ok", "fail");
    resultEl.classList.add(data.ok ? "ok" : "fail");
    resultEl.innerHTML = data.ok
      ? `<strong>Authentic</strong> — ${escapeHtml(data.message)}`
      : `<strong>Not verified</strong> — ${escapeHtml(data.message)}`;
  } catch {
    resultEl.classList.remove("hidden");
    resultEl.className = "result fail";
    resultEl.textContent = "Verification request failed.";
  }
});

setupDropzone($("#uploadDrop"), $("#uploadFile"), $("#uploadFileName"), $("#uploadSubmit"), $("#uploadBrowse"));
setupDropzone($("#verifyDrop"), $("#verifyFile"), $("#verifyFileName"), $("#verifySubmit"), $("#verifyBrowse"));

$("#refreshDocs").addEventListener("click", loadDocuments);
$("#refreshAudit").addEventListener("click", loadAudit);

loadDocuments();
loadAudit();
