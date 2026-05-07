const AI_API_ENDPOINT = "/api/analyze";

const state = {
  lastResult: null,
  history: JSON.parse(localStorage.getItem("sentinel-history") || "[]"),
  scanTimer: null,
  recognition: null,
  listening: false
};

const els = {
  messageInput: document.querySelector("#messageInput"),
  scanButton: document.querySelector("#scanButton"),
  voiceButton: document.querySelector("#voiceButton"),
  clearButton: document.querySelector("#clearButton"),
  dropZone: document.querySelector("#dropZone"),
  fileInput: document.querySelector("#fileInput"),
  fileStatus: document.querySelector("#fileStatus"),
  liveStatus: document.querySelector("#liveStatus"),
  modelStatus: document.querySelector("#modelStatus"),
  meterValue: document.querySelector("#meterValue"),
  probabilityValue: document.querySelector("#probabilityValue"),
  classification: document.querySelector("#classification"),
  threatLevel: document.querySelector("#threatLevel"),
  analysisLoader: document.querySelector("#analysisLoader"),
  suggestionList: document.querySelector("#suggestionList"),
  riskDriverList: document.querySelector("#riskDriverList"),
  phraseList: document.querySelector("#phraseList"),
  terminalLog: document.querySelector("#terminalLog"),
  radarScore: document.querySelector("#radarScore"),
  radarState: document.querySelector("#radarState"),
  historyGrid: document.querySelector("#historyGrid"),
  historyTemplate: document.querySelector("#historyTemplate"),
  clearHistoryButton: document.querySelector("#clearHistoryButton"),
  exportButton: document.querySelector("#exportButton"),
  copyLogsButton: document.querySelector("#copyLogsButton"),
  themeToggle: document.querySelector("#themeToggle")
};

const spamSignals = [
  { pattern: /\b(password|passcode|otp|one[- ]?time|2fa|verification code|pin)\b/i, weight: 28, label: "Credential or OTP request" },
  { pattern: /\b(account suspended|account locked|unusual activity|security alert|verify your account)\b/i, weight: 30, label: "Account security pressure" },
  { pattern: /\b(click|tap|open|visit|login|sign in|verify|confirm|update)\b.{0,80}(https?:\/\/|www\.|bit\.ly|tinyurl|t\.co)/is, weight: 32, label: "Action request with external link" },
  { pattern: /(https?:\/\/|www\.|bit\.ly|tinyurl|t\.co|\.ru\/|\.cn\/|\.top\/|\.xyz\/)/i, weight: 18, label: "External or shortened link" },
  { pattern: /\b(bank|paypal|upi|wallet|card|credit card|debit card|netbanking|payment)\b/i, weight: 18, label: "Financial account reference" },
  { pattern: /\b(urgent|immediately|within 24 hours|final notice|last warning|expires today|act now)\b/i, weight: 18, label: "Urgency or fear pressure" },
  { pattern: /\b(prize|winner|won|lottery|reward|gift card|cash bonus|claim now)\b/i, weight: 20, label: "Prize or reward lure" },
  { pattern: /\b(processing fee|release fee|customs fee|tax fee|advance fee|deposit)\b/i, weight: 22, label: "Advance-fee language" },
  { pattern: /\b(invoice|attachment|attached|download|macro|enable content|zip file|apk|exe)\b/i, weight: 18, label: "Attachment or download pressure" },
  { pattern: /\b(crypto|bitcoin|investment|guaranteed return|double your money|profit)\b/i, weight: 20, label: "High-risk investment promise" },
  { pattern: /\b(viagra|loan approved|debt relief|weight loss)\b/i, weight: 13, label: "Common spam marketplace terms" },
  { pattern: /[$\u20ac\u00a3]\s?\d+|\d+\s?(usd|dollars|rs|inr)/i, weight: 10, label: "Money amount mentioned" },
  { pattern: /[A-Z]{8,}/, weight: 8, label: "Aggressive formatting" },
  { pattern: /!{2,}/, weight: 8, label: "Repeated exclamation marks" },
  { pattern: /\bdear (customer|user|friend|beneficiary|account holder)\b/i, weight: 10, label: "Generic greeting" }
];

const safeSignals = [
  { pattern: /\b(meeting|agenda|invoice attached|project|schedule|minutes|thanks|regards)\b/i, weight: 8 },
  { pattern: /\b(re:|fw:|team|client|proposal|review)\b/i, weight: 5 },
  { pattern: /\b(mon|tue|wed|thu|fri|saturday|sunday|tomorrow|today)\b/i, weight: 4 }
];

function addLog(message, type = "info") {
  const line = document.createElement("li");
  const timestamp = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  line.textContent = `[${timestamp}] ${type.toUpperCase()} :: ${message}`;
  els.terminalLog.prepend(line);
  while (els.terminalLog.children.length > 42) {
    els.terminalLog.lastElementChild.remove();
  }
}

function setBusy(isBusy) {
  els.scanButton.disabled = isBusy;
  els.analysisLoader.classList.toggle("is-active", isBusy);
  els.liveStatus.textContent = isBusy ? "Scanning" : "Live";
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

function sigmoid(value) {
  return 1 / (1 + Math.exp(-value));
}

function localAnalyze(text) {
  const normalized = text.trim();
  const hits = [];
  let rawScore = normalized ? 4 : 0;
  let riskFloor = 0;

  spamSignals.forEach((signal) => {
    if (signal.pattern.test(normalized)) {
      rawScore += signal.weight;
      hits.push(signal.label);
    }
  });

  safeSignals.forEach((signal) => {
    if (signal.pattern.test(normalized)) {
      rawScore -= signal.weight;
    }
  });

  const wordCount = normalized.split(/\s+/).filter(Boolean).length;
  const linkCount = (normalized.match(/https?:\/\/|www\.|bit\.ly|tinyurl|t\.co/gi) || []).length;
  const digitRatio = normalized.length ? (normalized.match(/\d/g) || []).length / normalized.length : 0;
  const hasUrl = /(https?:\/\/|www\.|bit\.ly|tinyurl|t\.co)/i.test(normalized);
  const hasCredential = /\b(password|otp|pin|login|sign in|verify|verification code)\b/i.test(normalized);
  const hasFinance = /\b(bank|paypal|upi|wallet|card|payment|crypto|bitcoin|investment|money|cash)\b/i.test(normalized);
  const hasUrgency = /\b(urgent|immediately|expires|final notice|last warning|within 24 hours|act now)\b/i.test(normalized);
  const hasReward = /\b(prize|winner|won|lottery|reward|gift card|claim)\b/i.test(normalized);
  const hasDownload = /\b(download|attachment|attached|macro|enable content|apk|exe|zip)\b/i.test(normalized);

  if (hasUrl && hasCredential) {
    riskFloor = Math.max(riskFloor, 92);
    hits.push("High-confidence phishing structure");
  }

  if (hasFinance && hasUrgency && (hasUrl || hasCredential)) {
    riskFloor = Math.max(riskFloor, 88);
    hits.push("Financial pressure with urgent action");
  }

  if (hasReward && (hasUrl || /\b(fee|tax|deposit|claim)\b/i.test(normalized))) {
    riskFloor = Math.max(riskFloor, 86);
    hits.push("Prize scam pattern");
  }

  if (hasDownload && (hasUrgency || hasUrl)) {
    riskFloor = Math.max(riskFloor, 84);
    hits.push("Potential malware delivery pattern");
  }

  if (hasCredential && hasUrgency) {
    riskFloor = Math.max(riskFloor, 82);
    hits.push("Urgent credential harvesting pattern");
  }

  rawScore += clamp(linkCount * 8, 0, 20);
  rawScore += clamp(digitRatio * 90, 0, 16);
  rawScore += wordCount > 0 && wordCount < 5 ? 8 : 0;

  const probability = clamp(Math.max(Math.round(rawScore), riskFloor), 0, 99);
  const level = probability >= 72 ? "high" : probability >= 42 ? "medium" : "low";
  const verdict = probability >= 82 ? "Critical phishing/spam risk" : probability >= 60 ? "Spam likely" : probability >= 38 ? "Review advised" : "Legitimate likely";
  const suggestions = buildSuggestions(probability, hits, text);

  return {
    probability,
    level,
    verdict,
    hits: hits.length ? [...new Set(hits)].slice(0, 6) : ["No major spam trigger detected"],
    suggestions,
    source: "Local AI heuristic model",
    timestamp: new Date().toISOString(),
    excerpt: normalized.slice(0, 180)
  };
}

function buildSuggestions(probability, hits, text) {
  const suggestions = [];

  if (!text.trim()) {
    return ["Paste a complete message to begin analysis."];
  }

  if (probability >= 72) {
    suggestions.push("Quarantine the message and avoid opening embedded links.");
    suggestions.push("Verify the sender through a separate trusted channel.");
  } else if (probability >= 42) {
    suggestions.push("Inspect sender identity, links, and payment or login requests before responding.");
    suggestions.push("Ask for confirmation if the message requests sensitive action.");
  } else {
    suggestions.push("Message appears low risk, but keep normal verification habits.");
  }

  if (hits.some((hit) => hit.includes("Credential"))) {
    suggestions.push("Never enter passwords from links in this message.");
  }

  if (/(attachment|attached|invoice)/i.test(text)) {
    suggestions.push("Scan attachments before opening them on managed devices.");
  }

  return suggestions.slice(0, 4);
}

async function analyzeWithOptionalApi(text) {
  if (!AI_API_ENDPOINT) {
    await new Promise((resolve) => setTimeout(resolve, 380));
    return localAnalyze(text);
  }

  try {
    const response = await fetch(AI_API_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });

    if (!response.ok) {
      throw new Error(`API returned ${response.status}`);
    }

    const data = await response.json();
    return {
      ...localAnalyze(text),
      ...data,
      source: data.source || "Connected AI API"
    };
  } catch (error) {
    addLog(`AI API unavailable, using local model fallback: ${error.message}`, "warn");
    return localAnalyze(text);
  }
}

async function runScan(reason = "manual") {
  const text = els.messageInput.value;

  if (!text.trim()) {
    renderResult(localAnalyze(""));
    addLog("Scan skipped because input is empty", "warn");
    return;
  }

  setBusy(true);
  addLog(`Scan requested by ${reason}`);

  try {
    const result = await analyzeWithOptionalApi(text);
    state.lastResult = result;
    renderResult(result);
    saveHistory(result);
    addLog(`${result.verdict} at ${result.probability}% probability`, result.level === "high" ? "alert" : "ok");
  } finally {
    setBusy(false);
  }
}

function renderResult(result) {
  const probability = clamp(Number(result.probability) || 0, 0, 100);
  const offset = 314 - (314 * probability) / 100;
  const color = result.level === "high" ? "var(--danger)" : result.level === "medium" ? "var(--warn)" : "var(--accent)";

  els.meterValue.style.strokeDashoffset = offset;
  els.meterValue.style.stroke = color;
  els.probabilityValue.textContent = `${probability}%`;
  els.classification.textContent = result.verdict;
  els.radarScore.textContent = `${probability}%`;
  els.radarState.textContent = result.level === "high" ? "Threat detected" : result.level === "medium" ? "Review signal" : "Clean sweep";
  els.threatLevel.dataset.level = result.level;
  els.threatLevel.querySelector("strong").textContent = result.level[0].toUpperCase() + result.level.slice(1);
  els.modelStatus.textContent = result.source.includes("API") ? "AI API" : "Local AI";

  els.suggestionList.replaceChildren(...result.suggestions.map((suggestion) => {
    const item = document.createElement("li");
    item.textContent = suggestion;
    return item;
  }));

  const hits = result.hits && result.hits.length ? result.hits : ["No risk drivers detected."];
  els.riskDriverList.replaceChildren(...hits.map((hit) => {
    const item = document.createElement("li");
    item.textContent = hit;
    return item;
  }));

  renderSuspiciousPhrases(result);
}

function saveHistory(result) {
  const safeExcerpt = redactSensitiveText(result.excerpt || "");
  state.history = [
    {
      verdict: result.verdict,
      probability: result.probability,
      level: result.level,
      excerpt: safeExcerpt,
      timestamp: result.timestamp,
      hits: result.hits
    },
    ...state.history
  ].slice(0, 9);

  localStorage.setItem("sentinel-history", JSON.stringify(state.history));
  renderHistory();
}

function renderSuspiciousPhrases(result) {
  const text = els.messageInput.value;
  const patterns = [
    /\b(password|passcode|otp|one[- ]?time|2fa|verification code|pin)\b/gi,
    /\b(account suspended|account locked|unusual activity|security alert|verify your account)\b/gi,
    /\b(urgent|immediately|within 24 hours|final notice|last warning|expires today|act now)\b/gi,
    /\b(click|tap|open|visit|login|sign in|verify|confirm|update)\b/gi,
    /(https?:\/\/\S+|www\.\S+|bit\.ly\/\S+|tinyurl\.\S+|t\.co\/\S+)/gi,
    /\b(prize|winner|lottery|reward|gift card|cash bonus|claim now)\b/gi,
    /\b(bank|paypal|upi|wallet|card|payment|crypto|bitcoin|investment)\b/gi
  ];
  const phrases = [];

  patterns.forEach((pattern) => {
    const matches = text.match(pattern) || [];
    matches.forEach((match) => {
      const phrase = redactSensitiveText(match).slice(0, 54);
      if (phrase && !phrases.includes(phrase)) phrases.push(phrase);
    });
  });

  if (!phrases.length || result.probability < 38) {
    els.phraseList.replaceChildren(document.createTextNode("No suspicious phrases detected."));
    return;
  }

  els.phraseList.replaceChildren(...phrases.slice(0, 8).map((phrase) => {
    const chip = document.createElement("span");
    chip.textContent = phrase;
    return chip;
  }));
}

function redactSensitiveText(value) {
  return value
    .replace(/\b\d{4,8}\b/g, "[code redacted]")
    .replace(/\b(?:\d[ -]*?){12,19}\b/g, "[card redacted]")
    .replace(/\b(password|passcode|pin)\s*[:=]\s*\S+/gi, "$1: [redacted]");
}

function renderHistory() {
  if (!state.history.length) {
    els.historyGrid.innerHTML = '<p class="help">No saved scans yet. Run an analysis to build local history.</p>';
    return;
  }

  els.historyGrid.replaceChildren(...state.history.map((item) => {
    const card = els.historyTemplate.content.firstElementChild.cloneNode(true);
    card.querySelector(".history-verdict").textContent = item.verdict;
    card.querySelector("time").textContent = new Date(item.timestamp).toLocaleString();
    card.querySelector("p").textContent = item.excerpt || "No excerpt available.";
    card.querySelector("strong").textContent = `${item.probability}% probability`;
    card.dataset.level = item.level;
    return card;
  }));
}

function handleRealtimeInput() {
  window.clearTimeout(state.scanTimer);
  els.liveStatus.textContent = "Typing";
  state.scanTimer = window.setTimeout(() => runScan("real-time stream"), 620);
}

function setupVoiceInput() {
  const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;

  if (!SpeechRecognition) {
    els.voiceButton.disabled = true;
    els.voiceButton.textContent = "Voice unavailable";
    addLog("Speech recognition is not supported in this browser", "warn");
    return;
  }

  state.recognition = new SpeechRecognition();
  state.recognition.continuous = true;
  state.recognition.interimResults = true;
  state.recognition.lang = "en-US";

  state.recognition.addEventListener("result", (event) => {
    const transcript = Array.from(event.results)
      .slice(event.resultIndex)
      .map((result) => result[0].transcript)
      .join(" ");

    els.messageInput.value = `${els.messageInput.value} ${transcript}`.trim();
    handleRealtimeInput();
  });

  state.recognition.addEventListener("end", () => {
    state.listening = false;
    els.voiceButton.setAttribute("aria-pressed", "false");
    els.voiceButton.textContent = "Voice input";
  });
}

function toggleVoice() {
  if (!state.recognition) return;

  if (state.listening) {
    state.recognition.stop();
    addLog("Voice input stopped");
  } else {
    state.recognition.start();
    state.listening = true;
    els.voiceButton.setAttribute("aria-pressed", "true");
    els.voiceButton.textContent = "Listening...";
    addLog("Voice input started");
  }
}

function setupDropZone() {
  const openPicker = () => els.fileInput.click();

  els.dropZone.addEventListener("click", (event) => {
    if (event.target !== els.fileInput) openPicker();
  });

  els.dropZone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      openPicker();
    }
  });

  ["dragenter", "dragover"].forEach((eventName) => {
    els.dropZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
      els.dropZone.classList.add("is-dragging");
    });
  });

  ["dragleave", "drop"].forEach((eventName) => {
    els.dropZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      els.dropZone.classList.remove("is-dragging");
    });
  });

  els.dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    const [file] = event.dataTransfer.files;
    if (file) readInputFile(file);
  });

  els.fileInput.addEventListener("change", () => {
    const [file] = els.fileInput.files;
    if (file) readInputFile(file);
  });
}

function readInputFile(file) {
  const maxBytes = 80 * 1024;
  const allowedExtensions = [".txt", ".eml", ".csv", ".json", ".html", ".htm"];
  const extension = `.${file.name.split(".").pop().toLowerCase()}`;
  const isTextMime = /^(text\/|message\/rfc822|application\/json)/i.test(file.type || "");

  els.dropZone.classList.remove("is-loaded", "is-error");
  els.fileStatus.classList.remove("is-success", "is-error");

  if (file.size > maxBytes) {
    setFileStatus(`File is too large (${formatBytes(file.size)}). Maximum size is 80 KB.`, "error");
    addLog(`Rejected oversized file: ${file.name}`, "warn");
    return;
  }

  if (!allowedExtensions.includes(extension) && !isTextMime) {
    setFileStatus(`Unsupported file type: ${extension}. Upload a text, email, CSV, JSON, or HTML file.`, "error");
    addLog(`Rejected unsupported file: ${file.name}`, "warn");
    return;
  }

  setFileStatus(`Reading ${file.name} (${formatBytes(file.size)})...`, "info");

  const reader = new FileReader();
  reader.addEventListener("load", () => {
    const content = sanitizeFileContent(String(reader.result || ""));

    if (!content.trim()) {
      setFileStatus(`No readable text found in ${file.name}.`, "error");
      addLog(`No readable text found in file: ${file.name}`, "warn");
      return;
    }

    els.messageInput.value = content;
    setFileStatus(`Loaded ${file.name} (${formatBytes(file.size)}). Scan started automatically.`, "success");
    addLog(`Loaded file for analysis: ${file.name}`);
    runScan("file drop");
  });
  reader.addEventListener("error", () => {
    setFileStatus(`Could not read ${file.name}. Try a plain text export.`, "error");
    addLog(`File read failed: ${file.name}`, "warn");
  });
  reader.readAsText(file);
}

function sanitizeFileContent(content) {
  return content
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\r\n/g, "\n")
    .replace(/[ \t]{2,}/g, " ")
    .trim();
}

function setFileStatus(message, type) {
  els.fileStatus.textContent = message;
  els.fileStatus.classList.toggle("is-success", type === "success");
  els.fileStatus.classList.toggle("is-error", type === "error");
  els.dropZone.classList.toggle("is-loaded", type === "success");
  els.dropZone.classList.toggle("is-error", type === "error");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function exportReport() {
  const result = state.lastResult;

  if (!result) {
    addLog("Export requested before a completed scan", "warn");
    return;
  }

  const report = window.open("", "_blank");
  if (!report) {
    addLog("Popup blocked while generating report", "warn");
    return;
  }

  const safeExcerpt = escapeHtml(result.excerpt || "");
  const drivers = result.hits.map((hit) => `<li>${escapeHtml(hit)}</li>`).join("");
  const suggestions = result.suggestions.map((item) => `<li>${escapeHtml(item)}</li>`).join("");

  report.document.write(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <title>Babu Rao AI Scan Report</title>
      <style>
        body { margin: 40px; color: #111827; font-family: Inter, Arial, sans-serif; line-height: 1.55; }
        h1 { margin-bottom: 4px; font-size: 30px; }
        .meta { color: #64748b; margin-bottom: 28px; }
        .score { display: inline-block; padding: 14px 18px; border: 1px solid #d9e3e2; border-radius: 8px; font-size: 22px; font-weight: 800; }
        section { margin-top: 24px; page-break-inside: avoid; }
        pre { white-space: pre-wrap; padding: 16px; border-radius: 8px; background: #f5f7fa; }
        button { margin-top: 28px; padding: 12px 16px; border: 0; border-radius: 8px; color: white; background: #0f766e; font-weight: 700; }
        @media print { button { display: none; } body { margin: 24px; } }
      </style>
    </head>
    <body>
      <h1>Babu Rao AI Spam Scan Report</h1>
      <p class="meta">Generated ${new Date(result.timestamp).toLocaleString()} - ${escapeHtml(result.source)}</p>
      <div class="score">${result.probability}% - ${escapeHtml(result.verdict)} - ${escapeHtml(result.level.toUpperCase())}</div>
      <section><h2>Message Excerpt</h2><pre>${safeExcerpt}</pre></section>
      <section><h2>Risk Drivers</h2><ul>${drivers}</ul></section>
      <section><h2>Recommendations</h2><ul>${suggestions}</ul></section>
      <button onclick="window.print()">Save as PDF</button>
      <script>window.addEventListener("load", () => setTimeout(() => window.print(), 300));<\/script>
    </body>
    </html>
  `);
  report.document.close();
  addLog("PDF-ready report generated");
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

function setupReveal() {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) entry.target.classList.add("is-visible");
    });
  }, { threshold: 0.14 });

  document.querySelectorAll(".reveal").forEach((element) => observer.observe(element));
}

function bindEvents() {
  els.messageInput.addEventListener("input", handleRealtimeInput);
  els.scanButton.addEventListener("click", () => runScan("manual trigger"));
  els.clearButton.addEventListener("click", () => {
    els.messageInput.value = "";
    renderResult(localAnalyze(""));
    addLog("Input cleared");
  });
  els.voiceButton.addEventListener("click", toggleVoice);
  els.clearHistoryButton.addEventListener("click", () => {
    state.history = [];
    localStorage.removeItem("sentinel-history");
    renderHistory();
    addLog("Local scan history cleared");
  });
  els.exportButton.addEventListener("click", exportReport);
  els.copyLogsButton.addEventListener("click", async () => {
    const logs = Array.from(els.terminalLog.children).map((line) => line.textContent).join("\n");
    await navigator.clipboard.writeText(logs);
    addLog("Terminal logs copied");
  });
  document.querySelectorAll(".faq-list details").forEach((details) => {
    details.addEventListener("toggle", () => {
      if (!details.open) return;
      document.querySelectorAll(".faq-list details").forEach((item) => {
        if (item !== details) item.open = false;
      });
    });
  });
}

function init() {
  setupReveal();
  setupDropZone();
  setupVoiceInput();
  bindEvents();
  renderHistory();
  renderResult(localAnalyze(""));
  addLog("Babu Rao AI interface initialized");
  addLog("Local NLP model online");
}

init();
