(function () {
  "use strict";

  const csrfToken = getMeta("pqc-pki-csrf");
  let authRequired = getMeta("pqc-pki-auth-required") === "true";

  const state = {
    catalog: [],
    commonFlags: [],
    approvalFlags: [],
    status: null,
    history: [],
    selectedGroup: "root",
    selectedSubcommand: "init",
    rawMode: false,
    advancedOpen: false,
    formValues: {},
    commonValues: {},
    activeResult: null,
    daemonTimer: null
  };

  const els = {
    loginOverlay: byId("login-overlay"),
    loginForm: byId("login-form"),
    loginToken: byId("login-token"),
    loginError: byId("login-error"),
    logoutBtn: byId("logout-btn"),
    workspaceDir: byId("workspace-dir"),
    refreshStatusBtn: byId("refresh-status-btn"),
    backendPill: byId("backend-pill"),
    profilePill: byId("profile-pill"),
    ocspPillBtn: byId("ocsp-pill-btn"),
    rootBadge: byId("root-badge"),
    rootSummary: byId("root-summary"),
    interBadge: byId("inter-badge"),
    interSummary: byId("inter-summary"),
    policyBadge: byId("policy-badge"),
    policySummary: byId("policy-summary"),
    auditBadge: byId("audit-badge"),
    auditSummary: byId("audit-summary"),
    workflowSteps: byId("workflow-steps"),
    cmdSearch: byId("cmd-search"),
    cmdNav: byId("cmd-nav"),
    activeCmdTitle: byId("active-cmd-title"),
    activeCmdRole: byId("active-cmd-role"),
    activeCmdApproval: byId("active-cmd-approval"),
    activeCmdDaemon: byId("active-cmd-daemon"),
    activeCmdDesc: byId("active-cmd-desc"),
    rawModeToggle: byId("raw-mode-toggle"),
    commandForm: byId("command-form"),
    formFields: byId("form-fields"),
    advancedWrapper: byId("advanced-wrapper"),
    toggleAdvancedBtn: byId("toggle-advanced-btn"),
    advancedCount: byId("advanced-count"),
    advancedFields: byId("advanced-fields"),
    rawEditorBox: byId("raw-editor-box"),
    rawCommandInput: byId("raw-command-input"),
    cliPreview: byId("cli-preview"),
    executeBtn: byId("execute-btn"),
    stopOcspBtn: byId("stop-ocsp-btn"),
    copyCliBtn: byId("copy-cli-btn"),
    resetFormBtn: byId("reset-form-btn"),
    resultExitBadge: byId("result-exit-badge"),
    resultDuration: byId("result-duration"),
    resultTimestamp: byId("result-timestamp"),
    resultCmdBanner: byId("result-cmd-banner"),
    resultStdout: byId("result-stdout"),
    stderrBlock: byId("stderr-block"),
    resultStderr: byId("result-stderr"),
    resultJson: byId("result-json"),
    inventoryContent: byId("inventory-content"),
    daemonStateText: byId("daemon-state-text"),
    daemonLogs: byId("daemon-logs"),
    refreshOcspBtn: byId("refresh-ocsp-btn"),
    stopOcspPanelBtn: byId("stop-ocsp-panel-btn"),
    copyOutputBtn: byId("copy-output-btn"),
    copyJsonBtn: byId("copy-json-btn"),
    historyCount: byId("history-count"),
    historyList: byId("history-list")
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function getMeta(name) {
    const el = document.querySelector('meta[name="' + name + '"]');
    return el ? el.getAttribute("content") || "" : "";
  }

  async function apiFetch(path, options) {
    const opts = options ? Object.assign({}, options) : {};
    opts.headers = Object.assign({}, opts.headers || {});
    if (opts.method && opts.method.toUpperCase() === "POST") {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-CSRF-Token"] = csrfToken;
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(function () {
      return { error: "Invalid server response (" + res.status + ")" };
    });
    if (res.status === 401) {
      authRequired = true;
      els.loginOverlay.classList.remove("hidden");
      throw new Error(data.error || "Authentication required");
    }
    if (!res.ok) {
      throw new Error(data.error || "Request failed (" + res.status + ")");
    }
    return data;
  }

  async function bootstrap() {
    const dir = els.workspaceDir.value.trim();
    const qs = dir ? "?dir=" + encodeURIComponent(dir) : "";
    const data = await apiFetch("/api/bootstrap" + qs);
    authRequired = !!data.auth_required;
    if (authRequired) {
      els.logoutBtn.classList.remove("hidden");
    }
    if (!data.authenticated) {
      els.loginOverlay.classList.remove("hidden");
      return;
    }
    els.loginOverlay.classList.add("hidden");
    state.catalog = data.catalog || [];
    state.commonFlags = data.common_flags || [];
    state.approvalFlags = data.approval_flags || [];
    state.status = data.status || null;
    state.history = data.history || [];

    if (state.status && state.status.data_dir) {
      els.workspaceDir.value = state.status.data_dir;
      state.commonValues.dir = state.status.data_dir;
    }

    renderSidebar();
    renderStatus();
    renderWorkflow();
    renderInventory();
    renderHistory();
    selectCommand(state.selectedGroup, state.selectedSubcommand, true);
    if (state.history.length > 0 && !state.activeResult) {
      displayResult(state.history[0]);
    }
    syncDaemonPolling();
  }

  async function refreshStatus() {
    const dir = els.workspaceDir.value.trim();
    const qs = dir ? "?dir=" + encodeURIComponent(dir) : "";
    const st = await apiFetch("/api/status" + qs);
    state.status = st;
    state.commonValues.dir = dir || st.data_dir;
    renderStatus();
    renderWorkflow();
    renderInventory();
    renderForm();
    updatePreview();
  }

  function findCommand(group, sub) {
    for (const g of state.catalog) {
      if (g.id !== group) continue;
      for (const c of g.commands) {
        if (c.subcommand === sub) return c;
      }
    }
    return null;
  }

  function renderSidebar() {
    const q = els.cmdSearch.value.trim().toLowerCase();
    els.cmdNav.textContent = "";

    for (const g of state.catalog) {
      const matching = g.commands.filter(function (c) {
        if (!q) return true;
        return (
          c.title.toLowerCase().includes(q) ||
          c.description.toLowerCase().includes(q) ||
          g.title.toLowerCase().includes(q)
        );
      });
      if (matching.length === 0) continue;

      const wrap = document.createElement("div");
      wrap.className = "nav-group";

      const title = document.createElement("div");
      title.className = "nav-group-title";
      title.textContent = g.title;
      wrap.appendChild(title);

      for (const c of matching) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "nav-item";
        if (c.group === state.selectedGroup && c.subcommand === state.selectedSubcommand) {
          btn.classList.add("active");
        }

        const label = document.createElement("span");
        label.textContent = c.group + " " + c.subcommand;
        btn.appendChild(label);

        if (c.is_daemon) {
          const tag = document.createElement("span");
          tag.className = "nav-tag";
          tag.textContent = "daemon";
          btn.appendChild(tag);
        } else if (c.supports_approval) {
          const tag = document.createElement("span");
          tag.className = "nav-tag";
          tag.textContent = "quorum";
          btn.appendChild(tag);
        }

        btn.addEventListener("click", function () {
          selectCommand(c.group, c.subcommand, true);
        });
        wrap.appendChild(btn);
      }

      els.cmdNav.appendChild(wrap);
    }
  }

  function selectCommand(group, subcommand, resetDefaults, presetFlags) {
    const cmd = findCommand(group, subcommand);
    if (!cmd) return;

    state.selectedGroup = cmd.group;
    state.selectedSubcommand = cmd.subcommand;
    if (resetDefaults) {
      state.formValues = {};
      for (const f of cmd.flags) {
        if (f.default !== undefined && f.default !== "") {
          state.formValues[f.name] = f.type === "bool" ? f.default === "true" : f.default;
        }
      }
    }
    if (presetFlags) {
      Object.assign(state.formValues, presetFlags);
    }

    els.activeCmdTitle.textContent = "pqc-pki " + cmd.title;
    els.activeCmdRole.textContent = cmd.role;
    els.activeCmdDesc.textContent = cmd.description;
    els.activeCmdApproval.classList.toggle("hidden", !cmd.supports_approval);
    els.activeCmdDaemon.classList.toggle("hidden", !cmd.is_daemon);
    els.executeBtn.textContent = cmd.is_daemon ? "Start OCSP Responder" : "Execute Command";

    renderSidebar();
    renderForm();
    updatePreview();
  }

  function renderForm() {
    const cmd = findCommand(state.selectedGroup, state.selectedSubcommand);
    if (!cmd) return;

    els.formFields.textContent = "";
    els.advancedFields.textContent = "";

    const primaryFlags = cmd.flags.filter(function (f) { return !f.advanced; });
    const advFlags = cmd.flags.filter(function (f) { return f.advanced; });

    for (const f of primaryFlags) {
      els.formFields.appendChild(buildField(f, false));
    }

    if (primaryFlags.length === 0) {
      const note = document.createElement("div");
      note.className = "muted field full-width";
      note.textContent = "No required arguments for this command. Optional overrides are available below.";
      els.formFields.appendChild(note);
    }

    let extraAdv = advFlags.slice();
    if (cmd.supports_approval) {
      extraAdv = extraAdv.concat(state.approvalFlags);
    }
    if (cmd.supports_common_flags) {
      extraAdv = extraAdv.concat(state.commonFlags);
    }

    els.advancedWrapper.classList.toggle("hidden", extraAdv.length === 0);
    els.advancedCount.textContent = extraAdv.length + " optional flags";
    for (const f of extraAdv) {
      const isCommon = state.commonFlags.some(function (cf) { return cf.name === f.name; });
      els.advancedFields.appendChild(buildField(f, isCommon));
    }
  }

  function getFieldStore(isCommon) {
    return isCommon ? state.commonValues : state.formValues;
  }

  function buildField(f, isCommon) {
    const wrap = document.createElement("div");
    wrap.className = "field";
    if (f.type === "list") wrap.classList.add("full-width");

    const store = getFieldStore(isCommon);
    const curVal = store[f.name] !== undefined ? store[f.name] : "";

    const lbl = document.createElement("label");
    lbl.className = "field-label";
    lbl.textContent = f.label + " (--" + f.name + ")";
    if (f.required) {
      const star = document.createElement("span");
      star.className = "req-star";
      star.textContent = "*";
      lbl.appendChild(star);
    }
    wrap.appendChild(lbl);

    let inputEl;
    if (f.type === "bool") {
      const row = document.createElement("label");
      row.className = "checkbox-row";
      inputEl = document.createElement("input");
      inputEl.type = "checkbox";
      inputEl.checked = !!curVal;
      inputEl.addEventListener("change", function () {
        store[f.name] = inputEl.checked;
        updatePreview();
      });
      const txt = document.createElement("span");
      txt.textContent = f.help || "Enable --" + f.name;
      row.appendChild(inputEl);
      row.appendChild(txt);
      wrap.appendChild(row);
      return wrap;
    }

    if (f.type === "select") {
      inputEl = document.createElement("select");
      const opts = f.options || [];
      for (const optVal of opts) {
        const o = document.createElement("option");
        o.value = optVal;
        o.textContent = optVal === "" ? "(default)" : optVal;
        if (String(curVal) === optVal) o.selected = true;
        inputEl.appendChild(o);
      }
      inputEl.addEventListener("change", function () {
        store[f.name] = inputEl.value;
        updatePreview();
      });
    } else if (f.type === "list") {
      inputEl = document.createElement("textarea");
      inputEl.rows = 2;
      inputEl.placeholder = f.placeholder || "Comma or newline separated values";
      inputEl.value = Array.isArray(curVal) ? curVal.join("\n") : String(curVal || "");
      inputEl.addEventListener("input", function () {
        store[f.name] = inputEl.value;
        updatePreview();
      });
    } else {
      inputEl = document.createElement("input");
      inputEl.type = f.type === "int" ? "number" : "text";
      inputEl.placeholder = f.placeholder || "";
      inputEl.value = String(curVal || "");
      inputEl.spellcheck = false;
      inputEl.addEventListener("input", function () {
        store[f.name] = inputEl.value;
        updatePreview();
      });
    }

    wrap.appendChild(inputEl);

    if (f.help) {
      const helpEl = document.createElement("div");
      helpEl.className = "muted";
      helpEl.textContent = f.help;
      wrap.appendChild(helpEl);
    }

    const suggestions = suggestionsForKind(f.suggest_kind);
    if (suggestions.length > 0) {
      const chips = document.createElement("div");
      chips.className = "suggest-chips";
      for (const pathVal of suggestions.slice(0, 5)) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "suggest-chip";
        chip.textContent = pathVal;
        chip.title = "Use " + pathVal;
        chip.addEventListener("click", function () {
          if (f.type === "list") {
            const prev = String(inputEl.value || "").trim();
            inputEl.value = prev ? prev + "\n" + pathVal : pathVal;
            store[f.name] = inputEl.value;
          } else {
            inputEl.value = pathVal;
            store[f.name] = pathVal;
          }
          updatePreview();
        });
        chips.appendChild(chip);
      }
      wrap.appendChild(chips);
    }

    return wrap;
  }

  function suggestionsForKind(kind) {
    if (!kind || !state.status || !state.status.suggested_files) return [];
    const sf = state.status.suggested_files;
    if (kind === "csr") return sf.csrs || [];
    if (kind === "cert") return sf.certs || [];
    if (kind === "crl") return sf.crls || [];
    if (kind === "policy") return sf.policies || [];
    return [];
  }

  function buildArgList() {
    const cmd = findCommand(state.selectedGroup, state.selectedSubcommand);
    if (!cmd) return [];

    const args = [cmd.group, cmd.subcommand];
    const allFlags = cmd.flags.slice();
    if (cmd.supports_approval) allFlags.push.apply(allFlags, state.approvalFlags);
    if (cmd.supports_common_flags) allFlags.push.apply(allFlags, state.commonFlags);

    const seen = Object.create(null);
    for (const f of allFlags) {
      if (seen[f.name]) continue;
      seen[f.name] = true;
      const isCommon = state.commonFlags.some(function (cf) { return cf.name === f.name; });
      const val = isCommon ? state.commonValues[f.name] : state.formValues[f.name];
      if (val === undefined || val === null || val === "") continue;

      if (f.type === "bool") {
        if (val === true) args.push("--" + f.name);
      } else if (f.type === "list") {
        const parts = String(val).split(/[\n,]+/);
        for (const p of parts) {
          const t = p.trim();
          if (t) args.push("--" + f.name, t);
        }
      } else {
        const s = String(val).trim();
        if (s) args.push("--" + f.name, s);
      }
    }
    return args;
  }

  function formatCommandString(args) {
    return ["pqc-pki"].concat(args.map(function (a) {
      if (a === "" || /[\s"'\\$]/.test(a)) {
        return JSON.stringify(a);
      }
      return a;
    })).join(" ");
  }

  function updatePreview() {
    const cmdLine = formatCommandString(buildArgList());
    if (!state.rawMode) {
      els.cliPreview.textContent = cmdLine;
      els.rawCommandInput.value = cmdLine;
    } else {
      els.cliPreview.textContent = els.rawCommandInput.value.trim() || cmdLine;
    }
  }

  async function executeCurrentCommand() {
    const cmd = findCommand(state.selectedGroup, state.selectedSubcommand);
    if (!cmd) return;

    els.executeBtn.disabled = true;
    try {
      let payload;
      if (state.rawMode) {
        payload = { raw_command: els.rawCommandInput.value.trim() };
      } else {
        payload = {
          group: cmd.group,
          subcommand: cmd.subcommand,
          flags: state.formValues,
          common: cmd.supports_common_flags ? state.commonValues : {}
        };
      }

      const data = await apiFetch("/api/execute", {
        method: "POST",
        body: JSON.stringify(payload)
      });

      if (data.status) {
        state.status = data.status;
        renderStatus();
        renderWorkflow();
        renderInventory();
        renderForm();
      }
      if (data.result) {
        state.history.unshift(data.result);
        if (state.history.length > 50) state.history.length = 50;
        renderHistory();
        displayResult(data.result);
        if (data.result.is_daemon) {
          activateTab("daemon");
          syncDaemonPolling();
        }
      }
    } catch (err) {
      displayClientError(err.message || String(err));
    } finally {
      els.executeBtn.disabled = false;
    }
  }

  function displayClientError(msg) {
    els.resultExitBadge.className = "badge badge-err";
    els.resultExitBadge.textContent = "Request Rejected";
    els.resultDuration.textContent = "";
    els.resultTimestamp.textContent = new Date().toISOString();
    els.resultCmdBanner.classList.add("hidden");
    els.resultStdout.textContent = "";
    els.stderrBlock.classList.remove("hidden");
    els.resultStderr.textContent = msg;
    els.resultJson.textContent = "No JSON payload for this execution.";
    activateTab("terminal");
  }

  function displayResult(rec) {
    if (!rec) return;
    state.activeResult = rec;

    const code = rec.exit_code;
    els.resultExitBadge.textContent = "Exit " + code + (code === 0 ? " (OK)" : code === 3 ? " (ACCESS DENIED)" : code === 4 ? " (AUDIT PENDING)" : "");
    els.resultExitBadge.className = "badge " + (code === 0 ? "badge-ok" : (code === 2 || code === 4) ? "badge-warn" : "badge-err");
    els.resultDuration.textContent = rec.duration_ms + " ms";
    els.resultTimestamp.textContent = rec.finished_at || "";

    els.resultCmdBanner.textContent = rec.command_line;
    els.resultCmdBanner.classList.remove("hidden");

    els.resultStdout.textContent = rec.stdout || (rec.exit_code === 0 ? "(completed with empty stdout)" : "");
    if (rec.stderr) {
      els.stderrBlock.classList.remove("hidden");
      els.resultStderr.textContent = rec.stderr;
    } else {
      els.stderrBlock.classList.add("hidden");
      els.resultStderr.textContent = "";
    }

    if (rec.parsed_json) {
      try {
        els.resultJson.textContent = JSON.stringify(rec.parsed_json, null, 2);
      } catch (_) {
        els.resultJson.textContent = String(rec.parsed_json);
      }
    } else {
      els.resultJson.textContent = "No structured JSON output for this run. Enable --json on supported commands.";
    }

    if (rec.parsed_json && rec.exit_code === 0) {
      activateTab("json");
    } else {
      activateTab("terminal");
    }
    renderHistory();
  }

  function renderStatus() {
    const st = state.status;
    if (!st) return;

    if (st.development_only) {
      els.backendPill.className = "pill pill-warn";
      els.backendPill.textContent = "Backend: " + st.backend + " (DEV ONLY · Unencrypted PKCS#8)";
    } else {
      els.backendPill.className = "pill pill-ok";
      els.backendPill.textContent = "Backend: " + st.backend;
    }
    els.profilePill.className = st.profile === "production" ? "pill pill-ok" : "pill pill-neutral";
    els.profilePill.textContent = "Profile: " + (st.profile || "development");

    // Root CA card
    const root = st.root_ca || {};
    if (root.record) {
      els.rootBadge.className = "badge badge-ok";
      els.rootBadge.textContent = root.record.algorithm;
      els.rootSummary.textContent = root.record.subject + "\nSerial: " + root.record.serial_number + "\nExpires: " + formatTS(root.record.expires_at);
    } else if (root.initialized) {
      els.rootBadge.className = "badge badge-info";
      els.rootBadge.textContent = "Initialized";
      els.rootSummary.textContent = root.cert_path || "Root certificate present.";
    } else {
      els.rootBadge.className = "badge badge-muted";
      els.rootBadge.textContent = "Uninitialized";
      els.rootSummary.textContent = "Run 'root init' to establish the offline trust anchor.";
    }

    // Intermediate CA card
    const inter = st.intermediate_ca || {};
    if (inter.record) {
      els.interBadge.className = "badge badge-ok";
      els.interBadge.textContent = st.issued_leaf_count + " Leaf(s)";
      els.interSummary.textContent = inter.record.subject + " (" + inter.record.algorithm + ")\nSerial: " + inter.record.serial_number;
    } else if (inter.csr_generated) {
      els.interBadge.className = "badge badge-warn";
      els.interBadge.textContent = "CSR Ready";
      els.interSummary.textContent = "Awaiting 'root sign-intermediate' and 'intermediate import-certificate'.";
    } else if (inter.key_initialized) {
      els.interBadge.className = "badge badge-info";
      els.interBadge.textContent = "Key Ready";
      els.interSummary.textContent = "Next: run 'intermediate create-csr'.";
    } else {
      els.interBadge.className = "badge badge-muted";
      els.interBadge.textContent = "Pending";
      els.interSummary.textContent = "Run 'intermediate init' after Root CA setup.";
    }

    // Keys & Policy card
    const keyCount = (st.keys || []).length;
    const pol = st.access_policy || {};
    els.policyBadge.className = pol.installed ? "badge badge-ok" : "badge badge-muted";
    els.policyBadge.textContent = keyCount + " Key(s) · " + (pol.installed ? "RBAC #" + pol.serial : "No RBAC");
    if (pol.installed) {
      els.policySummary.textContent = "Operators: " + (pol.operators || []).join(", ") + "\nPolicy: " + (pol.hash || "").slice(0, 20) + "...";
    } else {
      els.policySummary.textContent = "Standalone keys: " + keyCount + "\nNo access policy installed (dev mode).";
    }

    // Audit card
    const aud = st.audit || {};
    if (aud.exists && aud.verified) {
      els.auditBadge.className = "badge badge-ok";
      els.auditBadge.textContent = aud.records + " Verified";
      els.auditSummary.textContent = "SHA-256 hash chain verified\n" + (aud.path || "");
    } else if (aud.exists && aud.error) {
      els.auditBadge.className = "badge badge-err";
      els.auditBadge.textContent = "Verify Failed";
      els.auditSummary.textContent = aud.error;
    } else {
      els.auditBadge.className = "badge badge-muted";
      els.auditBadge.textContent = "Empty";
      els.auditSummary.textContent = "Audit trail initializes on first PKI operation.";
    }

    renderDaemonState(st.ocsp);
  }

  function renderWorkflow() {
    const st = state.status || {};
    const rootCert = (st.root_ca && st.root_ca.cert_path) || "./pki/root/certificates/root-ca.crt.pem";
    const interCSR = (st.intermediate_ca && st.intermediate_ca.csr_path) || "./pki/intermediate/requests/intermediate-ca.csr.pem";
    const interCert = (st.intermediate_ca && st.intermediate_ca.cert_path) || "./pki/intermediate/certificates/intermediate-ca.crt.pem";
    const leafCSRs = (st.suggested_files && st.suggested_files.csrs) || [];
    const leafCerts = (st.suggested_files && st.suggested_files.certs) || [];
    const firstLeafCSR = leafCSRs.find(function (p) { return !p.includes("intermediate-ca"); }) || "./api.csr.pem";
    const firstLeafCert = leafCerts.find(function (p) { return !p.includes("root-ca") && !p.includes("intermediate-ca"); }) || "./api.crt.pem";

    const steps = [
      { label: "1. root init", group: "root", sub: "init", done: !!(st.root_ca && st.root_ca.initialized), preset: {} },
      { label: "2. intermediate init", group: "intermediate", sub: "init", done: !!(st.intermediate_ca && st.intermediate_ca.key_initialized), preset: {} },
      { label: "3. intermediate create-csr", group: "intermediate", sub: "create-csr", done: !!(st.intermediate_ca && st.intermediate_ca.csr_generated), preset: {} },
      { label: "4. root sign-intermediate", group: "root", sub: "sign-intermediate", done: !!(st.intermediate_ca && st.intermediate_ca.cert_imported), preset: { csr: interCSR, out: "./intermediate-ca.crt.pem" } },
      { label: "5. intermediate import", group: "intermediate", sub: "import-certificate", done: !!(st.intermediate_ca && st.intermediate_ca.cert_imported), preset: { cert: "./intermediate-ca.crt.pem", root: rootCert } },
      { label: "6. leaf create-csr", group: "leaf", sub: "create-csr", done: (st.issued_leaf_count || 0) > 0, preset: { "common-name": "api.intellidiode.local", dns: "api.intellidiode.local", ip: "192.168.1.100", "csr-out": "./api.csr.pem" } },
      { label: "7. leaf issue", group: "leaf", sub: "issue", done: (st.issued_leaf_count || 0) > 0, preset: { csr: firstLeafCSR, profile: "server", out: "./api.crt.pem", "chain-out": "./api-chain.pem" } },
      { label: "8. certificate verify", group: "certificate", sub: "verify", done: false, preset: { leaf: firstLeafCert, intermediate: interCert, root: rootCert, dns: "api.intellidiode.local" } }
    ];

    els.workflowSteps.textContent = "";
    for (const step of steps) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "wf-btn" + (step.done ? " done" : "");
      btn.textContent = step.label;
      btn.addEventListener("click", function () {
        state.rawMode = false;
        els.rawModeToggle.checked = false;
        els.rawEditorBox.classList.add("hidden");
        selectCommand(step.group, step.sub, true, step.preset);
      });
      els.workflowSteps.appendChild(btn);
    }
  }

  function renderInventory() {
    const st = state.status;
    els.inventoryContent.textContent = "";
    if (!st) return;

    const leafBox = document.createElement("div");
    leafBox.className = "inv-box";
    const lh = document.createElement("h3");
    lh.textContent = "Issued Leaf Certificates (" + (st.issued_leafs || []).length + ")";
    leafBox.appendChild(lh);
    if ((st.issued_leafs || []).length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "No issued leaf records yet.";
      leafBox.appendChild(empty);
    } else {
      for (const rec of st.issued_leafs) {
        const row = document.createElement("div");
        row.className = "inv-row";
        row.textContent = rec.certificate_id + " | " + rec.subject + " | " + rec.algorithm + "\nserial: " + rec.serial_number + " | profile: " + rec.certificate_profile;
        leafBox.appendChild(row);
      }
    }
    els.inventoryContent.appendChild(leafBox);

    const keyBox = document.createElement("div");
    keyBox.className = "inv-box";
    const kh = document.createElement("h3");
    kh.textContent = "Standalone Keys (" + (st.keys || []).length + ")";
    keyBox.appendChild(kh);
    if ((st.keys || []).length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "No standalone keys in key directory.";
      keyBox.appendChild(empty);
    } else {
      for (const k of st.keys) {
        const row = document.createElement("div");
        row.className = "inv-row";
        row.textContent = k.key_id + " | " + k.algorithm + " | " + k.status + "\nfp: " + k.public_key_fingerprint;
        keyBox.appendChild(row);
      }
    }
    els.inventoryContent.appendChild(keyBox);
  }

  function renderHistory() {
    els.historyCount.textContent = String(state.history.length);
    els.historyList.textContent = "";
    if (state.history.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-note";
      empty.textContent = "No commands run yet.";
      els.historyList.appendChild(empty);
      return;
    }

    for (const item of state.history) {
      const card = document.createElement("div");
      card.className = "history-item";
      if (state.activeResult && state.activeResult.id === item.id) {
        card.classList.add("active");
      }

      const top = document.createElement("div");
      top.className = "history-item-top";
      const title = document.createElement("span");
      title.className = "history-cmd";
      title.textContent = item.group + " " + item.subcommand;
      const badge = document.createElement("span");
      badge.className = "badge " + (item.exit_code === 0 ? "badge-ok" : (item.exit_code === 2 || item.exit_code === 4) ? "badge-warn" : "badge-err");
      badge.textContent = "exit " + item.exit_code;
      top.appendChild(title);
      top.appendChild(badge);
      card.appendChild(top);

      const sub = document.createElement("div");
      sub.className = "history-sub";
      sub.textContent = item.command_line;
      card.appendChild(sub);

      const foot = document.createElement("div");
      foot.className = "history-actions";
      const dur = document.createElement("span");
      dur.className = "muted";
      dur.textContent = item.duration_ms + " ms";
      const loadBtn = document.createElement("button");
      loadBtn.type = "button";
      loadBtn.className = "btn btn-secondary btn-xs";
      loadBtn.textContent = "Load Raw";
      loadBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        selectCommand(item.group, item.subcommand, false);
        state.rawMode = true;
        els.rawModeToggle.checked = true;
        els.rawEditorBox.classList.remove("hidden");
        els.rawCommandInput.value = item.command_line;
        updatePreview();
      });
      foot.appendChild(dur);
      foot.appendChild(loadBtn);
      card.appendChild(foot);

      card.addEventListener("click", function () {
        displayResult(item);
      });
      els.historyList.appendChild(card);
    }
  }

  function renderDaemonState(ocsp) {
    if (!ocsp) return;
    if (ocsp.running) {
      els.ocspPillBtn.className = "pill pill-ok";
      els.ocspPillBtn.textContent = "OCSP: Running";
      els.stopOcspBtn.classList.remove("hidden");
      els.daemonStateText.textContent = "Running (" + (ocsp.command_line || "") + ")";
    } else {
      els.ocspPillBtn.className = "pill pill-neutral";
      els.ocspPillBtn.textContent = "OCSP: Stopped";
      els.stopOcspBtn.classList.add("hidden");
      els.daemonStateText.textContent = ocsp.stopped_at ? "Stopped (exit " + ocsp.last_exit + ")" : "Stopped";
    }
    if (ocsp.output && ocsp.output.length > 0) {
      els.daemonLogs.textContent = ocsp.output.join("\n");
    }
  }

  function syncDaemonPolling() {
    if (state.daemonTimer) {
      clearInterval(state.daemonTimer);
      state.daemonTimer = null;
    }
    if (state.status && state.status.ocsp && state.status.ocsp.running) {
      state.daemonTimer = setInterval(async function () {
        try {
          const st = await apiFetch("/api/ocsp/status");
          if (state.status) state.status.ocsp = st;
          renderDaemonState(st);
          if (!st.running && state.daemonTimer) {
            clearInterval(state.daemonTimer);
            state.daemonTimer = null;
          }
        } catch (_) {}
      }, 2500);
    }
  }

  async function stopOCSPDaemon() {
    try {
      const st = await apiFetch("/api/ocsp/stop", { method: "POST", body: "{}" });
      if (state.status) state.status.ocsp = st;
      renderDaemonState(st);
      syncDaemonPolling();
    } catch (err) {
      displayClientError(err.message || String(err));
    }
  }

  function activateTab(name) {
    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === name);
    });
    document.querySelectorAll(".tab-pane").forEach(function (pane) {
      const match = pane.id === "tab-" + name;
      pane.classList.toggle("active", match);
      pane.classList.toggle("hidden", !match);
    });
  }

  function formatTS(raw) {
    if (!raw) return "--";
    return String(raw).replace("T", " ").replace("Z", " UTC");
  }

  function copyText(text, btn) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text || "").then(function () {
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = prev; }, 1200);
    }).catch(function () {});
  }

  // Event listeners
  els.loginForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    els.loginError.classList.add("hidden");
    try {
      await apiFetch("/api/login", {
        method: "POST",
        body: JSON.stringify({ token: els.loginToken.value })
      });
      els.loginToken.value = "";
      await bootstrap();
    } catch (err) {
      els.loginError.textContent = err.message || "Login failed";
      els.loginError.classList.remove("hidden");
    }
  });

  els.logoutBtn.addEventListener("click", async function () {
    await apiFetch("/api/logout", { method: "POST", body: "{}" }).catch(function () {});
    els.loginOverlay.classList.remove("hidden");
  });

  els.refreshStatusBtn.addEventListener("click", function () {
    refreshStatus().catch(function (err) { displayClientError(err.message); });
  });
  els.workspaceDir.addEventListener("change", function () {
    refreshStatus().catch(function (err) { displayClientError(err.message); });
  });
  els.cmdSearch.addEventListener("input", renderSidebar);

  els.toggleAdvancedBtn.addEventListener("click", function () {
    state.advancedOpen = !state.advancedOpen;
    els.advancedFields.classList.toggle("hidden", !state.advancedOpen);
    els.toggleAdvancedBtn.setAttribute("aria-expanded", String(state.advancedOpen));
  });

  els.rawModeToggle.addEventListener("change", function () {
    state.rawMode = els.rawModeToggle.checked;
    els.rawEditorBox.classList.toggle("hidden", !state.rawMode);
    if (state.rawMode) {
      els.rawCommandInput.value = formatCommandString(buildArgList());
    }
    updatePreview();
  });
  els.rawCommandInput.addEventListener("input", updatePreview);

  els.commandForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    executeCurrentCommand();
  });
  document.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
      executeCurrentCommand();
    }
  });

  els.resetFormBtn.addEventListener("click", function () {
    selectCommand(state.selectedGroup, state.selectedSubcommand, true);
  });
  els.copyCliBtn.addEventListener("click", function () {
    copyText(els.cliPreview.textContent, els.copyCliBtn);
  });
  els.copyOutputBtn.addEventListener("click", function () {
    const out = els.resultStdout.textContent + (els.resultStderr.textContent ? "\n\n[stderr]\n" + els.resultStderr.textContent : "");
    copyText(out, els.copyOutputBtn);
  });
  els.copyJsonBtn.addEventListener("click", function () {
    copyText(els.resultJson.textContent, els.copyJsonBtn);
  });

  els.ocspPillBtn.addEventListener("click", function () {
    activateTab("daemon");
  });
  els.stopOcspBtn.addEventListener("click", stopOCSPDaemon);
  els.stopOcspPanelBtn.addEventListener("click", stopOCSPDaemon);
  els.refreshOcspBtn.addEventListener("click", async function () {
    const st = await apiFetch("/api/ocsp/status").catch(function () { return null; });
    if (st) renderDaemonState(st);
  });

  document.querySelectorAll(".tab-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      activateTab(btn.getAttribute("data-tab"));
    });
  });

  bootstrap().catch(function (err) {
    displayClientError(err.message || String(err));
  });
})();
