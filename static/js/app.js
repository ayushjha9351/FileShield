/* FileShield — Client-Side Dashboard Controller (CSP-safe, no inline scripts) */

(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
    var units = ["B", "KB", "MB", "GB"];
    var val = bytes;
    var idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return idx === 0 ? Math.round(val) + " B" : val.toFixed(2) + " " + units[idx];
  }

  /* Sidebar mobile toggle */
  var sidebar = document.getElementById("sidebar");
  var backdrop = document.getElementById("sidebarBackdrop");
  var menuToggle = document.getElementById("menuToggle");
  var sidebarClose = document.getElementById("sidebarClose");

  function setSidebarOpen(isOpen) {
    if (!sidebar || !backdrop) return;
    sidebar.classList.toggle("open", isOpen);
    backdrop.classList.toggle("open", isOpen);
  }
  if (menuToggle) menuToggle.addEventListener("click", function () { setSidebarOpen(true); });
  if (sidebarClose) sidebarClose.addEventListener("click", function () { setSidebarOpen(false); });
  if (backdrop) backdrop.addEventListener("click", function () { setSidebarOpen(false); });

  /* Apply width bars and SVG gauge offsets without inline styles */
  document.querySelectorAll(".risk-fill-mini[data-width]").forEach(function (el) {
    var raw = parseFloat(el.getAttribute("data-width") || "0");
    var clamped = Math.max(0, Math.min(100, raw));
    el.style.width = clamped + "%";
  });

  document.querySelectorAll(".gauge-progress[data-score]").forEach(function (circle) {
    var score = Math.max(0, Math.min(100, parseFloat(circle.getAttribute("data-score") || "0")));
    var circumference = 2 * Math.PI * 50;
    var offset = circumference * (1 - score / 100);
    circle.style.strokeDasharray = circumference.toFixed(2);
    circle.style.strokeDashoffset = offset.toFixed(2);
  });

  /* Delete confirmation forms */
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      var msg = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  /* Copy SHA-256 button */
  document.querySelectorAll(".copy-btn[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var targetEl = targetId ? document.getElementById(targetId) : null;
      if (!targetEl) return;
      var text = targetEl.textContent.trim();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var original = btn.textContent;
          btn.textContent = "Copied!";
          window.setTimeout(function () { btn.textContent = original; }, 1600);
        });
      }
    });
  });

  /* Dashboard Upload & Drag-and-Drop */
  var uploadForm = document.getElementById("uploadForm");
  if (!uploadForm) return;

  var dropzone = document.getElementById("dropzone");
  var fileInput = document.getElementById("fileInput");
  var selectedInfo = document.getElementById("selectedFileInfo");
  var selectedName = document.getElementById("selectedFileName");
  var selectedSize = document.getElementById("selectedFileSize");
  var submitBtn = document.getElementById("scanSubmitBtn");
  var clearBtn = document.getElementById("clearFileBtn");
  var progressPanel = document.getElementById("scanProgress");
  var progressLabel = document.getElementById("progressLabel");
  var progressFill = document.getElementById("progressBarFill");
  var errorBanner = document.getElementById("scanErrorBanner");
  var resultBanner = document.getElementById("scanResultBanner");
  var resVerdict = document.getElementById("resVerdict");
  var resFilename = document.getElementById("resFilename");
  var resEngineRule = document.getElementById("resEngineRule");
  var resScore = document.getElementById("resScore");
  var resSummary = document.getElementById("resSummary");
  var resReportLink = document.getElementById("resReportLink");
  var resPdfLink = document.getElementById("resPdfLink");
  var vtToggle = document.getElementById("vtToggle");

  var maxBytes = parseInt(uploadForm.getAttribute("data-max-bytes") || "26214400", 10);
  var allowedExts = (uploadForm.getAttribute("data-allowed") || "")
    .split(",")
    .map(function (s) { return s.trim().toLowerCase(); })
    .filter(Boolean);

  var currentFile = null;
  var progressTimer = null;

  function showError(msg) {
    if (!errorBanner) return;
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function hideFeedback() {
    if (errorBanner) errorBanner.classList.add("hidden");
    if (resultBanner) resultBanner.classList.add("hidden");
  }

  function setProgressStep(step, percent, label) {
    if (!progressPanel) return;
    progressPanel.classList.remove("hidden");
    if (progressFill) progressFill.style.width = percent + "%";
    if (progressLabel) progressLabel.textContent = label;
    progressPanel.querySelectorAll(".pstep").forEach(function (el) {
      var num = parseInt(el.getAttribute("data-step") || "0", 10);
      el.classList.toggle("done", num < step);
      el.classList.toggle("active", num === step);
    });
  }

  function startSimulatedProgress() {
    var step = 1;
    setProgressStep(1, 20, "Uploading to isolated temporary storage...");
    progressTimer = window.setInterval(function () {
      step += 1;
      if (step === 2) setProgressStep(2, 45, "Validating extension, MIME type, and magic bytes...");
      else if (step === 3) setProgressStep(3, 68, "Computing SHA-256 hash and Shannon entropy...");
      else if (step === 4) setProgressStep(4, 88, "Running ClamAV CLI and YARA rule engines...");
      else if (progressTimer) {
        window.clearInterval(progressTimer);
        progressTimer = null;
      }
    }, 320);
  }

  function stopProgress() {
    if (progressTimer) {
      window.clearInterval(progressTimer);
      progressTimer = null;
    }
    if (progressPanel) progressPanel.classList.add("hidden");
  }

  function updateStats(stats) {
    if (!stats) return;
    var map = {
      statTotal: stats.total_scans,
      statClean: stats.clean_count,
      statSuspicious: stats.suspicious_count,
      statMalicious: stats.malicious_count,
    };
    Object.keys(map).forEach(function (id) {
      var el = document.getElementById(id);
      if (el && map[id] !== undefined) el.textContent = String(map[id]);
    });
  }

  function showResult(data) {
    if (!resultBanner) return;
    var v = String(data.verdict || "SCAN ERROR");
    var vClass = "verdict-" + v.toLowerCase().replace(/\s+/g, "-");
    resVerdict.className = "verdict-badge " + vClass;
    resVerdict.textContent = v;
    resFilename.textContent = data.filename || "";
    resEngineRule.textContent =
      "Engine: " + (data.primary_engine || "N/A") +
      "  ·  Match: " + (data.matched_rules_summary || "None");
    resScore.textContent = String(data.risk_score ?? 0);
    resSummary.textContent = data.summary || "";
    resReportLink.setAttribute("href", data.report_url || "#");
    resPdfLink.setAttribute("href", data.pdf_url || "#");
    resultBanner.classList.remove("hidden");
    updateStats(data.stats);
  }

  function selectFile(file) {
    hideFeedback();
    if (!file) return;
    var parts = file.name.split(".");
    var ext = parts.length > 1 ? parts.pop().toLowerCase() : "";
    if (!ext || (allowedExts.length && allowedExts.indexOf(ext) === -1)) {
      showError(
        "File extension '." + (ext || "none") + "' is not allowed. Permitted: " +
        allowedExts.map(function (e) { return "." + e; }).join(", ")
      );
      clearSelection();
      return;
    }
    if (file.size === 0) {
      showError("Empty (0-byte) files cannot be scanned.");
      clearSelection();
      return;
    }
    if (file.size > maxBytes) {
      showError("File exceeds maximum allowed size (" + formatBytes(maxBytes) + ").");
      clearSelection();
      return;
    }

    currentFile = file;
    selectedName.textContent = file.name;
    selectedSize.textContent = "(" + formatBytes(file.size) + ")";
    selectedInfo.classList.remove("hidden");
    submitBtn.disabled = false;
    clearBtn.classList.remove("hidden");
  }

  function clearSelection() {
    currentFile = null;
    fileInput.value = "";
    selectedInfo.classList.add("hidden");
    submitBtn.disabled = true;
    clearBtn.classList.add("hidden");
  }

  dropzone.addEventListener("click", function () { fileInput.click(); });
  dropzone.addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", function () {
    if (fileInput.files && fileInput.files[0]) selectFile(fileInput.files[0]);
  });
  clearBtn.addEventListener("click", function () {
    clearSelection();
    hideFeedback();
  });

  ["dragenter", "dragover"].forEach(function (evtName) {
    dropzone.addEventListener(evtName, function (e) {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach(function (evtName) {
    dropzone.addEventListener(evtName, function (e) {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.remove("dragover");
    });
  });
  dropzone.addEventListener("drop", function (e) {
    var dt = e.dataTransfer;
    if (dt && dt.files && dt.files[0]) {
      selectFile(dt.files[0]);
    }
  });

  function setBusy(isBusy) {
    submitBtn.disabled = isBusy || !currentFile;
    document.querySelectorAll(".demo-run-btn").forEach(function (b) { b.disabled = isBusy; });
  }

  uploadForm.addEventListener("submit", function (e) {
    e.preventDefault();
    if (!currentFile) {
      showError("Please choose a file first.");
      return;
    }
    hideFeedback();
    setBusy(true);
    startSimulatedProgress();

    var formData = new FormData();
    formData.append("file", currentFile);
    formData.append("csrf_token", getCsrfToken());
    if (vtToggle && vtToggle.checked && !vtToggle.disabled) {
      formData.append("enable_virustotal", "true");
    }

    fetch(uploadForm.getAttribute("action"), {
      method: "POST",
      headers: {
        "X-CSRF-Token": getCsrfToken(),
        "X-Requested-With": "XMLHttpRequest",
      },
      body: formData,
    })
      .then(function (resp) {
        return resp.json().then(function (body) {
          return { ok: resp.ok, body: body };
        });
      })
      .then(function (res) {
        stopProgress();
        setBusy(false);
        if (!res.ok) {
          showError(res.body.error || "Scan failed.");
          return;
        }
        clearSelection();
        showResult(res.body);
      })
      .catch(function () {
        stopProgress();
        setBusy(false);
        showError("Network or server error while communicating with local FileShield backend.");
      });
  });

  /* Harmless Demo Mode Buttons */
  document.querySelectorAll(".demo-run-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var url = btn.getAttribute("data-demo-url");
      var sampleName = btn.getAttribute("data-sample-name") || "demo sample";
      if (!url) return;

      hideFeedback();
      setBusy(true);
      setProgressStep(2, 55, "Running real scan pipeline on inert demo sample: " + sampleName + "...");

      fetch(url, {
        method: "POST",
        headers: {
          "X-CSRF-Token": getCsrfToken(),
          "X-Requested-With": "XMLHttpRequest",
          "Accept": "application/json",
        },
      })
        .then(function (resp) {
          return resp.json().then(function (body) {
            return { ok: resp.ok, body: body };
          });
        })
        .then(function (res) {
          stopProgress();
          setBusy(false);
          if (!res.ok) {
            showError(res.body.error || "Demo scan failed.");
            return;
          }
          showResult(res.body);
        })
        .catch(function () {
          stopProgress();
          setBusy(false);
          showError("Could not execute demo scan.");
        });
    });
  });
})();
