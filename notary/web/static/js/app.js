/**
 * Notary — Lógica cliente interactiva, accesible y ligera.
 */

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initTabs();
  initDropzones();
  initSignerTabs();
  initDynamicOptions();
  initVerifyForm();
  initSignForm();
  initCosignForm();
  initDnieDiagnostics();
});

/* ==========================================================================
   Gestión de Temas (Claro, Oscuro, Automático)
   ========================================================================== */
function initTheme() {
  const themeBtns = document.querySelectorAll(".theme-btn");
  const savedTheme = localStorage.getItem("notary_theme") || "auto";

  applyTheme(savedTheme);

  themeBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const theme = btn.dataset.theme;
      localStorage.setItem("notary_theme", theme);
      applyTheme(theme);
    });
  });

  function applyTheme(theme) {
    themeBtns.forEach((b) => {
      const active = b.dataset.theme === theme;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", active ? "true" : "false");
    });

    if (theme === "auto") {
      document.documentElement.removeAttribute("data-theme-override");
    } else {
      document.documentElement.setAttribute("data-theme-override", theme);
    }
  }
}

/* ==========================================================================
   Navegación por Pestañas
   ========================================================================== */
function initTabs() {
  const tabs = document.querySelectorAll(".nav-tab");
  const panels = document.querySelectorAll(".tab-panel");

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const targetPanelId = tab.getAttribute("aria-controls");

      tabs.forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });

      panels.forEach((p) => {
        p.classList.remove("active");
        p.hidden = true;
      });

      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");

      const targetPanel = document.getElementById(targetPanelId);
      if (targetPanel) {
        targetPanel.classList.add("active");
        targetPanel.hidden = false;

        // Si se abre la pestaña de DNIe, refrescar automáticamente
        if (targetPanelId === "panel-dnie") {
          loadDnieDiagnostics();
        }
      }
    });
  });
}

/* ==========================================================================
   Zonas de Soltar Archivos (Dropzones)
   ========================================================================== */
function initDropzones() {
  const dropzones = document.querySelectorAll(".dropzone");

  dropzones.forEach((dz) => {
    const input = dz.querySelector(".dropzone-input");
    const prompt = dz.querySelector(".dz-prompt");
    const preview = dz.querySelector(".dz-preview");
    const nameEl = preview.querySelector(".file-name");
    const sizeEl = preview.querySelector(".file-size");
    const removeBtn = preview.querySelector(".dz-remove");

    // Click en la zona abre el selector de archivo
    dz.addEventListener("click", (e) => {
      if (e.target !== removeBtn && !removeBtn.contains(e.target)) {
        input.click();
      }
    });

    // Accesibilidad por teclado (Enter o Espacio abre selector)
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        input.click();
      }
    });

    // Eventos drag & drop
    ["dragenter", "dragover"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dz.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dz.classList.remove("dragover");
      });
    });

    dz.addEventListener("drop", (e) => {
      const files = e.dataTransfer.files;
      if (files && files.length > 0) {
        input.files = files;
        updateFilePreview(files[0], prompt, preview, nameEl, sizeEl);
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });

    input.addEventListener("change", () => {
      if (input.files && input.files.length > 0) {
        updateFilePreview(input.files[0], prompt, preview, nameEl, sizeEl);
      } else {
        clearFilePreview(prompt, preview, nameEl, sizeEl);
      }
    });

    removeBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      input.value = "";
      clearFilePreview(prompt, preview, nameEl, sizeEl);
      input.dispatchEvent(new Event("change", { bubbles: true }));
    });
  });
}

function updateFilePreview(file, prompt, preview, nameEl, sizeEl) {
  nameEl.textContent = file.name;
  sizeEl.textContent = formatBytes(file.size);
  prompt.classList.add("hidden");
  preview.classList.remove("hidden");
}

function clearFilePreview(prompt, preview, nameEl, sizeEl) {
  nameEl.textContent = "";
  sizeEl.textContent = "";
  preview.classList.add("hidden");
  prompt.classList.remove("hidden");
}

function formatBytes(bytes, decimals = 1) {
  if (bytes === 0) return "0 Bytes";
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ["Bytes", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + " " + sizes[i];
}

/* ==========================================================================
   Selector de Métodos de Firma (Test, Software, DNIe)
   ========================================================================== */
function initSignerTabs() {
  const groups = [
    { container: "#form-sign", inputId: "#signer_type" },
    { container: "#form-cosign", inputId: "#cosign_signer_type" },
  ];

  groups.forEach(({ container, inputId }) => {
    const form = document.querySelector(container);
    if (!form) return;

    const tabs = form.querySelectorAll(".signer-tab");
    const panels = form.querySelectorAll(".signer-panel");
    const hiddenInput = form.querySelector(inputId);

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        const type = tab.dataset.signer;
        tabs.forEach((t) => t.classList.remove("active"));
        panels.forEach((p) => {
          p.classList.remove("active");
          p.hidden = true;
        });

        tab.classList.add("active");
        if (hiddenInput) hiddenInput.value = type;

        const targetPanel = form.querySelector(`[id$="-panel-${type}"]`);
        if (targetPanel) {
          targetPanel.classList.add("active");
          targetPanel.hidden = false;
        }
      });
    });
  });
}

/* ==========================================================================
   Opciones Dinámicas de Formularios
   ========================================================================== */
function initDynamicOptions() {
  // Opciones de TSA personalizada
  const tsRadios = document.querySelectorAll('input[name="timestamp_type"]');
  const customTsaGroup = document.getElementById("custom-tsa-group");

  tsRadios.forEach((r) => {
    r.addEventListener("change", () => {
      if (customTsaGroup) {
        customTsaGroup.classList.toggle("hidden", r.value !== "custom");
      }
    });
  });

  // Checkbox de LTV (muestra campo de cadena)
  const ltvCheck = document.getElementById("sign-ltv");
  const chainGroup = document.getElementById("chain-files-group");
  if (ltvCheck && chainGroup) {
    ltvCheck.addEventListener("change", () => {
      chainGroup.classList.toggle("hidden", !ltvCheck.checked);
    });
  }

  // Cambio de formato a PAdES: validar extensión .pdf
  const formatRadios = document.querySelectorAll('input[name="format"]');
  const signDocInput = document.getElementById("sign-doc");
  formatRadios.forEach((r) => {
    r.addEventListener("change", () => {
      if (signDocInput) {
        if (r.value === "pades") {
          signDocInput.setAttribute("accept", ".pdf");
        } else {
          signDocInput.removeAttribute("accept");
        }
      }
    });
  });
}

/* ==========================================================================
   Formulario de Verificación
   ========================================================================== */
function initVerifyForm() {
  const form = document.getElementById("form-verify");
  const btn = document.getElementById("btn-submit-verify");
  const emptyState = document.getElementById("verify-empty");
  const resultContent = document.getElementById("verify-content-result");
  const verdictBanner = document.getElementById("verdict-banner");
  const verdictBadge = document.getElementById("verdict-badge");
  const verdictTitle = document.getElementById("verdict-title");
  const verdictDesc = document.getElementById("verdict-desc");
  const signersList = document.getElementById("signers-list");
  const cliPre = document.getElementById("cli-output-text");
  const copyBtn = document.getElementById("btn-copy-log");

  if (!form) return;

  if (copyBtn && cliPre) {
    copyBtn.addEventListener("click", () => {
      navigator.clipboard.writeText(cliPre.textContent).then(() => {
        showToast("Registro copiado al portapapeles", "success");
      });
    });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();

    setLoading(btn, true, "Verificando...");
    emptyState.classList.add("hidden");
    resultContent.classList.add("hidden");

    const formData = new FormData(form);

    try {
      const res = await fetch("/api/verify", {
        method: "POST",
        body: formData,
      });

      const data = await res.json();
      if (!res.ok && !data.verdict) {
        throw new Error(data.error || "Error al verificar la firma.");
      }

      renderVerificationResults(data);
    } catch (err) {
      showToast(err.message, "error");
      emptyState.classList.remove("hidden");
    } finally {
      setLoading(btn, false, "Verificar firma");
    }
  });

  function renderVerificationResults(data) {
    const verdict = (data.verdict || "INVALID").toUpperCase();

    // Actualizar Banner
    verdictBanner.className = `verdict-banner ${verdict.toLowerCase()}`;
    verdictBadge.textContent = verdict;

    if (verdict === "VALID") {
      verdictTitle.textContent = "Firma digital VÁLIDA";
      verdictDesc.textContent = data.verdict_message || "Todos los controles criptográficos y temporales son correctos.";
    } else if (verdict === "INDETERMINATE") {
      verdictTitle.textContent = "Validez INDETERMINADA";
      verdictDesc.textContent = data.verdict_message || "No se puede confirmar la validez (falta cadena de confianza o datos).";
    } else {
      verdictTitle.textContent = "Firma INVÁLIDA";
      verdictDesc.textContent = data.verdict_message || "La firma no supera los controles de integridad o de seguridad.";
    }

    // Renderizar firmantes
    signersList.innerHTML = "";
    if (data.signers && data.signers.length > 0) {
      data.signers.forEach((s) => {
        const card = document.createElement("div");
        card.className = "signer-card";
        card.innerHTML = `
          <div class="signer-card-header">
            <span class="signer-name">👤 ${escapeHtml(s.signer || "Firmante " + s.index)}</span>
            <span class="badge ${s.status === "VALID" ? "badge-success" : s.status === "INDETERMINATE" ? "badge-warning" : "badge-danger"}">${s.status}</span>
          </div>
          <div class="check-grid">
            <div class="check-item check-success">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Formato:</span> <span class="check-val">${escapeHtml(s.format || "CAdES")}</span></div>
            </div>
            <div class="check-item ${s.digest ? "check-success" : "check-warning"}">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Resumen:</span> <span class="check-val">${escapeHtml(s.digest || "Verificado")}</span></div>
            </div>
            <div class="check-item ${s.math ? "check-success" : "check-warning"}">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Criptografía:</span> <span class="check-val">${escapeHtml(s.math || "OK")}</span></div>
            </div>
            <div class="check-item ${s.chain && !s.chain.includes("NO") ? "check-success" : "check-warning"}">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Cadena:</span> <span class="check-val">${escapeHtml(s.chain || "Cadena comprobada")}</span></div>
            </div>
            <div class="check-item ${s.timestamp && !s.timestamp.includes("NO") ? "check-success" : "check-warning"}">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Sello RFC 3161:</span> <span class="check-val">${escapeHtml(s.timestamp || "No incluido")}</span></div>
            </div>
            <div class="check-item ${s.validity ? "check-success" : "check-warning"}">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Validez temporal:</span> <span class="check-val">${escapeHtml(s.validity || "Vigente")}</span></div>
            </div>
            <div class="check-item check-success">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <div><span class="check-label">Estado OCSP:</span> <span class="check-val">${escapeHtml(s.ocsp || "No aplica")}</span></div>
            </div>
          </div>
        `;
        signersList.appendChild(card);
      });
    }

    cliPre.textContent = data.raw_output || "(Sin salida de consola)";
    resultContent.classList.remove("hidden");
  }
}

/* ==========================================================================
   Formulario de Firma
   ========================================================================== */
function initSignForm() {
  const form = document.getElementById("form-sign");
  const btn = document.getElementById("btn-submit-sign");
  const emptyState = document.getElementById("sign-empty");
  const resultContent = document.getElementById("sign-content-result");
  const downloadLink = document.getElementById("btn-download-signed");
  const filenameEl = document.getElementById("sign-filename");
  const logPre = document.getElementById("sign-log-text");

  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();

    setLoading(btn, true, "Firmando...");
    emptyState.classList.add("hidden");
    resultContent.classList.add("hidden");

    const formData = new FormData(form);

    try {
      const res = await fetch("/api/sign", {
        method: "POST",
        body: formData,
      });

      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || "Error generando la firma.");
      }

      downloadLink.href = `/api/download/${data.download_token}`;
      downloadLink.setAttribute("download", data.filename);
      filenameEl.textContent = `${data.filename} (${formatBytes(data.file_size)})`;
      logPre.textContent = data.log || "(Sin salida)";
      resultContent.classList.remove("hidden");
      showToast("¡Documento firmado con éxito!", "success");
    } catch (err) {
      showToast(err.message, "error");
      emptyState.classList.remove("hidden");
    } finally {
      setLoading(btn, false, "Firmar documento");
    }
  });
}

/* ==========================================================================
   Formulario de Co-firma
   ========================================================================== */
function initCosignForm() {
  const form = document.getElementById("form-cosign");
  const btn = document.getElementById("btn-submit-cosign");
  const emptyState = document.getElementById("cosign-empty");
  const resultContent = document.getElementById("cosign-content-result");
  const downloadLink = document.getElementById("btn-download-cosigned");
  const filenameEl = document.getElementById("cosign-filename");
  const logPre = document.getElementById("cosign-log-text");

  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();

    setLoading(btn, true, "Añadiendo co-firma...");
    emptyState.classList.add("hidden");
    resultContent.classList.add("hidden");

    const formData = new FormData(form);

    try {
      const res = await fetch("/api/cosign", {
        method: "POST",
        body: formData,
      });

      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || "Error al co-firmar.");
      }

      downloadLink.href = `/api/download/${data.download_token}`;
      downloadLink.setAttribute("download", data.filename);
      filenameEl.textContent = `${data.filename} (${formatBytes(data.file_size)})`;
      logPre.textContent = data.log || "(Sin salida)";
      resultContent.classList.remove("hidden");
      showToast("¡Co-firma generada correctamente!", "success");
    } catch (err) {
      showToast(err.message, "error");
      emptyState.classList.remove("hidden");
    } finally {
      setLoading(btn, false, "Añadir co-firma");
    }
  });
}

/* ==========================================================================
   Diagnóstico DNIe y PIN Guard
   ========================================================================== */
function initDnieDiagnostics() {
  const refreshBtn = document.getElementById("btn-refresh-dnie");
  const resetPinBtn = document.getElementById("btn-reset-pin-guard");
  const setPinBtn = document.getElementById("btn-set-pin-guard");

  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => {
      loadDnieDiagnostics();
    });
  }

  if (resetPinBtn) {
    resetPinBtn.addEventListener("click", async () => {
      try {
        const res = await fetch("/api/pin-guard", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "reset" }),
        });
        const data = await res.json();
        showToast(data.message || "Contador reiniciado.", "success");
        loadDnieDiagnostics();
      } catch (err) {
        showToast("Error al reiniciar contador", "error");
      }
    });
  }

  if (setPinBtn) {
    setPinBtn.addEventListener("click", async () => {
      const valStr = prompt("Introduce el número de fallos consumidos (0, 1, 2 o 3):", "0");
      if (valStr === null) return;
      const num = parseInt(valStr, 10);
      if (isNaN(num) || num < 0 || num > 3) {
        showToast("Introduce un número entero entre 0 y 3", "error");
        return;
      }

      try {
        const res = await fetch("/api/pin-guard", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "set", value: num }),
        });
        const data = await res.json();
        showToast(data.message || "Contador fijado.", "success");
        loadDnieDiagnostics();
      } catch (err) {
        showToast("Error al fijar contador", "error");
      }
    });
  }
}

async function loadDnieDiagnostics() {
  const statusCircle = document.getElementById("dnie-status-circle");
  const statusTitle = document.getElementById("dnie-status-title");
  const statusDesc = document.getElementById("dnie-status-desc");
  const moduleEl = document.getElementById("dnie-module");
  const countEl = document.getElementById("dnie-readers-count");
  const tokenPresentEl = document.getElementById("dnie-token-present");
  const serialEl = document.getElementById("dnie-serial");
  const labelEl = document.getElementById("dnie-label");
  const certsContainer = document.getElementById("dnie-certs-container");
  const gaugeSummary = document.getElementById("pin-gauge-summary");

  statusTitle.textContent = "Consultando lectores y tarjeta...";
  statusDesc.textContent = "Comunicándose con el subsistema PKCS#11";

  try {
    const res = await fetch("/api/dnie/info");
    const data = await res.json();

    moduleEl.textContent = data.module_path || "No detectado";
    countEl.textContent = data.readers_count || 0;

    if (data.token_present && data.token_info) {
      statusCircle.className = "status-circle active";
      statusTitle.textContent = "DNIe detectado y listo";
      statusDesc.textContent = `${data.token_info.label} (${data.token_info.model || "Smart Card"})`;
      tokenPresentEl.textContent = "SÍ";
      serialEl.textContent = data.token_info.serial || "Desconocido";
      labelEl.textContent = data.token_info.label || "-";
    } else {
      statusCircle.className = "status-circle";
      statusTitle.textContent = data.readers_count > 0 ? "Lector detectado, sin tarjeta insertada" : "Sin lectores detectados";
      statusDesc.textContent = data.readers_count > 0 ? "Introduce el DNIe en la ranura o activa DNIe Remote" : "Conecta un lector USB o abre DNIe Remote";
      tokenPresentEl.textContent = "NO";
      serialEl.textContent = "-";
      labelEl.textContent = "-";
    }

    // Actualizar indicador visual de PIN Guard
    const failures = data.pin_guard ? data.pin_guard.failures : 0;
    const maxAllowed = data.pin_guard ? data.pin_guard.max_allowed : 2;

    [0, 1, 2, 3].forEach((step) => {
      const stepEl = document.getElementById(`step-${step}`);
      if (stepEl) {
        stepEl.classList.toggle("current", step === failures);
      }
    });

    if (gaugeSummary) {
      if (failures >= 3) {
        gaugeSummary.innerHTML = `<span style="color: var(--danger); font-weight: 700;">¡PIN Bloqueado! Acude a un PAD policial para desbloquearlo.</span>`;
      } else if (failures >= maxAllowed) {
        gaugeSummary.innerHTML = `Contador local: <strong style="color: var(--warning);">${failures} / ${maxAllowed}</strong> fallos. Notary rechaza pedir PIN por precaución.`;
      } else {
        gaugeSummary.innerHTML = `Contador local: <strong>${failures} / ${maxAllowed}</strong> fallos permitidos. Estado seguro.`;
      }
    }

    // Listar certificados
    certsContainer.innerHTML = "";
    if (data.certificates && data.certificates.length > 0) {
      data.certificates.forEach((c) => {
        const item = document.createElement("div");
        item.className = "cert-item";
        item.innerHTML = `
          <div class="cert-role">${escapeHtml(c.role)}</div>
          <div class="meta-row"><span class="meta-label">Titular:</span><span class="meta-val">${escapeHtml(c.subject)}</span></div>
          <div class="meta-row"><span class="meta-label">Emisor:</span><span class="meta-val">${escapeHtml(c.issuer)}</span></div>
          <div class="meta-row"><span class="meta-label">Validez:</span><span class="meta-val">${escapeHtml(c.not_before)} hasta ${escapeHtml(c.not_after)}</span></div>
          <div class="meta-row"><span class="meta-label">Usos clave:</span><span class="meta-val">${escapeHtml(c.key_usages.join(", ") || "-")}</span></div>
        `;
        certsContainer.appendChild(item);
      });
    } else {
      certsContainer.innerHTML = `<p class="text-muted">${data.token_present ? "No se leyeron certificados X.509 públicos." : "Inserta tu DNIe para inspeccionar los certificados públicos del chip."}</p>`;
    }
  } catch (err) {
    statusCircle.className = "status-circle error";
    statusTitle.textContent = "Error al consultar estado";
    statusDesc.textContent = err.message;
  }
}

/* ==========================================================================
   Utilidades y Toast
   ========================================================================== */
function setLoading(btn, isLoading, text) {
  const textEl = btn.querySelector(".btn-text");
  const spinner = btn.querySelector(".spinner");

  btn.disabled = isLoading;
  if (textEl && text) textEl.textContent = text;
  if (spinner) spinner.classList.toggle("hidden", !isLoading);
}

function showToast(message, type = "info") {
  const toast = document.getElementById("toast");
  if (!toast) return;

  toast.textContent = message;
  toast.className = `toast toast-${type}`;
  toast.classList.remove("hidden");

  clearTimeout(toast._timeout);
  toast._timeout = setTimeout(() => {
    toast.classList.add("hidden");
  }, 4000);
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
