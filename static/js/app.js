// PhishShield AI - Interactive Client-Side Scanning & Telemetry Engine

async function performScan() {
  const input = document.getElementById("urlInput");
  const url = input.value.trim();
  const scanBtn = document.getElementById("scanBtn");
  const radarLoader = document.getElementById("radarLoader");
  const resultsContainer = document.getElementById("resultsContainer");

  if (!url) {
    alert("Please enter a valid website URL to scan.");
    return;
  }

  // Show Radar Animation
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  if (radarLoader) radarLoader.style.display = "block";
  if (resultsContainer) resultsContainer.style.display = "none";

  try {
    const response = await fetch("/api/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url, check_telemetry: true })
    });

    const json = await response.json();

    if (json.success && json.data) {
      renderScanResults(json.data);
    } else {
      alert("Error: " + (json.error || "Failed to evaluate URL"));
    }
  } catch (err) {
    alert("Server connection error during scan: " + err);
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan";
    if (radarLoader) radarLoader.style.display = "none";
  }
}

function testUrl(targetUrl) {
  const input = document.getElementById("urlInput");
  if (input) {
    input.value = targetUrl;
    performScan();
  }
}

function renderScanResults(data) {
  const resultsContainer = document.getElementById("resultsContainer");
  if (!resultsContainer) return;

  // 1. Gauge & Verdict Metadata
  const gaugeFill = document.getElementById("gaugeFillPath");
  const gaugeVerdict = document.getElementById("gaugeVerdictText");
  const gaugeConf = document.getElementById("gaugeConfidenceText");
  
  const isLegit = (data.verdict === "LEGITIMATE");
  const isSuspicious = (data.verdict === "SUSPICIOUS");
  const color = isLegit ? "#00f2fe" : (isSuspicious ? "#ffa502" : "#ff4757");

  if (gaugeVerdict) {
    gaugeVerdict.textContent = data.verdict;
    gaugeVerdict.style.color = color;
  }
  if (gaugeConf) {
    gaugeConf.textContent = `${data.confidence_score}% confidence`;
  }
  if (gaugeFill) {
    gaugeFill.style.stroke = color;
    // Semi-circle circumference = PI * r = 3.14159 * 80 = 251.3
    const maxArc = 251.3;
    const progress = Math.min(100, Math.max(0, data.confidence_score)) / 100;
    gaugeFill.style.strokeDashoffset = (maxArc * (1 - progress)).toString();
  }

  // Metadata Table
  const metaUrl = document.getElementById("metaUrl");
  const metaDomain = document.getElementById("metaDomain");
  const metaTld = document.getElementById("metaTld");
  if (metaUrl) metaUrl.textContent = data.url;
  if (metaDomain) metaDomain.textContent = data.domain || "--";
  if (metaTld) metaTld.textContent = data.tld || "--";

  // 2. Signal Breakdown Checklist Table
  const signalsTable = document.getElementById("signalsTable");
  if (signalsTable && data.signals) {
    signalsTable.innerHTML = "";
    data.signals.forEach(sig => {
      const tr = document.createElement("tr");
      const isSafe = (sig.status === "safe");
      const icon = isSafe ? `<span class="signal-icon-safe">✓</span>` : `<span class="signal-icon-alert">!</span>`;
      const valClass = isSafe ? "signal-val-safe" : "signal-val-alert";

      tr.innerHTML = `
        <td>${icon} <span style="color: #cbd5e1;">${sig.name}</span></td>
        <td class="${valClass}">${sig.value}</td>
      `;
      signalsTable.appendChild(tr);
    });
  }

  // 3. Holistic Verdict Progress Bars
  const holisticTitle = document.getElementById("holisticVerdictTitle");
  const holisticConf = document.getElementById("holisticConfidenceSub");
  const holisticBars = document.getElementById("holisticBarsContainer");

  if (holisticTitle) {
    holisticTitle.textContent = data.verdict;
    holisticTitle.style.color = color;
  }
  if (holisticConf) {
    holisticConf.textContent = `${data.confidence_score}% confidence`;
  }

  if (holisticBars && data.holistic_breakdown) {
    holisticBars.innerHTML = "";
    Object.values(data.holistic_breakdown).forEach(item => {
      const row = document.createElement("div");
      row.className = "holistic-row";
      row.innerHTML = `
        <div class="holistic-lbl">${item.label}</div>
        <div class="holistic-bar-bg">
          <div class="holistic-bar-fill" style="width: ${item.value}%; background: ${color};"></div>
        </div>
        <div class="holistic-weight">${item.weight}</div>
      `;
      holisticBars.appendChild(row);
    });
  }



  // 5. WHOIS Registration Telemetry Card
  const whois = data.telemetry?.whois || {};
  const ageBadge = document.getElementById("whoisAgeBadge");
  if (ageBadge) {
    ageBadge.textContent = whois.domain_age_str || "Unknown age";
    if (whois.is_brand_new) {
      ageBadge.style.borderColor = "var(--danger-red)";
      ageBadge.style.color = "var(--danger-red)";
    } else {
      ageBadge.style.borderColor = "var(--accent-cyan)";
      ageBadge.style.color = "var(--accent-cyan)";
    }
  }

  const wReg = document.getElementById("whoisRegistrar");
  const wCre = document.getElementById("whoisCreated");
  const wExp = document.getElementById("whoisExpires");
  const wUpd = document.getElementById("whoisUpdated");
  const wOrg = document.getElementById("whoisOrg");
  const wCou = document.getElementById("whoisCountry");

  if (wReg) wReg.textContent = whois.registrar || "--";
  if (wCre) wCre.textContent = whois.created_date || "--";
  if (wExp) wExp.textContent = whois.expires_date || "--";
  if (wUpd) wUpd.textContent = whois.updated_date || "--";
  if (wOrg) wOrg.textContent = whois.org || "--";
  if (wCou) wCou.textContent = whois.country || "--";

  const whoisNsBox = document.getElementById("whoisNsContainer");
  if (whoisNsBox) {
    whoisNsBox.innerHTML = "";
    const nsList = data.telemetry?.dns_ns_records || [];
    if (nsList.length > 0) {
      nsList.slice(0, 6).forEach(ns => {
        const pill = document.createElement("span");
        pill.className = "data-pill";
        pill.textContent = ns;
        whoisNsBox.appendChild(pill);
      });
    } else {
      whoisNsBox.innerHTML = `<span style="font-size: 0.8rem; color: var(--text-muted);">No WHOIS nameservers listed</span>`;
    }
  }

  // 6. DNS Resolution Telemetry Card
  const dnsABox = document.getElementById("dnsAContainer");
  const dnsMxBox = document.getElementById("dnsMxContainer");
  const dnsNsBox = document.getElementById("dnsNsContainer");

  if (dnsABox) {
    dnsABox.innerHTML = "";
    const aList = data.telemetry?.dns_a_records || [];
    if (aList.length > 0) {
      aList.forEach(a => {
        const pill = document.createElement("span");
        pill.className = "data-pill";
        pill.style.color = "var(--accent-cyan)";
        pill.textContent = a;
        dnsABox.appendChild(pill);
      });
    } else {
      dnsABox.innerHTML = `<span class="data-pill" style="color: var(--danger-red);">Unresolved / NXDOMAIN</span>`;
    }
  }

  if (dnsMxBox) {
    dnsMxBox.innerHTML = "";
    const mxList = data.telemetry?.dns_mx_records || [];
    if (mxList.length > 0) {
      mxList.slice(0, 3).forEach(mx => {
        const pill = document.createElement("span");
        pill.className = "data-pill";
        pill.textContent = mx;
        dnsMxBox.appendChild(pill);
      });
    } else {
      dnsMxBox.innerHTML = `<span style="font-size: 0.8rem; color: var(--text-muted);">None</span>`;
    }
  }

  if (dnsNsBox) {
    dnsNsBox.innerHTML = "";
    const nsList = data.telemetry?.dns_ns_records || [];
    if (nsList.length > 0) {
      nsList.slice(0, 4).forEach(ns => {
        const pill = document.createElement("span");
        pill.className = "data-pill";
        pill.textContent = ns;
        dnsNsBox.appendChild(pill);
      });
    } else {
      dnsNsBox.innerHTML = `<span style="font-size: 0.8rem; color: var(--text-muted);">None</span>`;
    }
  }

  // Display results and scroll smoothly into view
  resultsContainer.style.display = "block";
  resultsContainer.scrollIntoView({ behavior: "smooth" });
}

// Allow Enter key to trigger scan
document.addEventListener("DOMContentLoaded", () => {
  const urlInput = document.getElementById("urlInput");
  if (urlInput) {
    urlInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        performScan();
      }
    });
  }
});
