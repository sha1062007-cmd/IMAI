/**
 * MessageGuard Web Extension Content Script
 * Observes email open events in Gmail Web and Outlook Web.
 * Extracts:
 *  - Real URLs from anchor tags (<a>) and plain text
 *  - Sender address from email metadata elements
 *  - Subject line
 *  - Raw RFC 2822 headers if accessible or Show-original text
 * Sends full structured payload to the backend.
 */

(function () {
    console.log("[MessageGuard] Content script initialized on Webmail.");

    const BACKEND_URL = "http://127.0.0.1:8000";

    function extractUrls(container) {
        const urls = new Set();
        // 1. Extract from all <a> tags
        const links = container.querySelectorAll("a[href]");
        links.forEach(a => {
            const href = a.getAttribute("href");
            if (href && (href.startsWith("http://") || href.startsWith("https://"))) {
                // Filter out standard webmail internal navigation links
                if (!href.includes("mail.google.com") && !href.includes("outlook.live.com")) {
                    urls.add(href);
                }
            }
        });

        // 2. Extract plain text URLs using regex
        const text = container.innerText || "";
        const urlMatches = text.match(/https?:\/\/[^\s<>"]+/g) || [];
        urlMatches.forEach(u => urls.add(u.replace(/[.,;)]+$/, "")));

        return Array.from(urls);
    }

    function extractEmailMetadata() {
        // Gmail Web specific selectors
        const senderElem = document.querySelector("span[email], .gD, span.go");
        const sender = senderElem ? (senderElem.getAttribute("email") || senderElem.innerText.trim()) : "";

        const subjectElem = document.querySelector("h2.hP, .ha h2");
        const subject = subjectElem ? subjectElem.innerText.trim() : "";

        return { sender, subject };
    }

    function injectVerdictBanner(emailContainer, result) {
        if (document.getElementById("messageguard-verdict-banner")) return;

        const banner = document.createElement("div");
        banner.id = "messageguard-verdict-banner";
        banner.style.margin = "14px 0";
        banner.style.padding = "14px 18px";
        banner.style.borderRadius = "8px";
        banner.style.fontFamily = "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif";
        banner.style.boxShadow = "0 4px 12px rgba(0,0,0,0.12)";
        banner.style.display = "flex";
        banner.style.flexDirection = "column";
        banner.style.gap = "8px";
        banner.style.zIndex = "999";

        const risk = result.risk_score;
        const color = risk >= 70 ? "#D32F2F" : (risk >= 40 ? "#F57C00" : (risk > 25 ? "#FBC02D" : "#388E3C"));
        const bgColor = risk >= 70 ? "#FFEBEE" : (risk >= 40 ? "#FFF3E0" : (risk > 25 ? "#FFFDE7" : "#E8F5E9"));

        banner.style.backgroundColor = bgColor;
        banner.style.borderLeft = `6px solid ${color}`;

        let geoHtml = "No external relay detected";
        if (result.geolocations && result.geolocations.length > 0) {
            const g = result.geolocations[0];
            geoHtml = `${g.city || "Unknown"}, ${g.country || "Unknown"} (ISP: ${g.isp || "N/A"}) — <i>${g.attribution_label}</i>`;
        }

        banner.innerHTML = `
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <div>
                    <span style="font-weight:bold; color:${color}; font-size:15px;">[PS106] ${result.ps106_verdict} (Risk: ${result.risk_score}/100)</span>
                    <span style="margin-left:10px; font-size:12px; color:#555;">Case ID: ${result.case_id}</span>
                </div>
                <a href="${BACKEND_URL}/generate-report/${result.case_id}" target="_blank" style="background:${color}; color:#fff; padding:6px 12px; border-radius:4px; text-decoration:none; font-size:12px; font-weight:bold;">
                    Download Forensic Report (PDF)
                </a>
            </div>
            <div style="font-size:12px; color:#333; line-height:1.5;">
                <strong>Cryptographic Integrity:</strong> SPF: <b>${result.spf_result}</b> | DKIM: <b>${result.dkim_result}</b> | DMARC: <b>${result.dmarc_result}</b><br/>
                <strong>Observed Infrastructure:</strong> ${geoHtml}
            </div>
            ${result.threat_intel_hits && result.threat_intel_hits.length > 0 && result.threat_intel_hits[0] !== "Clean" ? `
                <div style="font-size:11px; color:#C62828; font-weight:bold;">
                    ⚠️ Corroborated Threat Signals: ${result.threat_intel_hits.join("; ")}
                </div>
            ` : ""}
        `;

        emailContainer.prepend(banner);
    }

    function checkAndAnalyzeEmail() {
        // Find main message body container in Gmail or Outlook
        const emailBody = document.querySelector(".a3s.aiL, div[role='main'] .rps_");
        if (emailBody && !document.getElementById("messageguard-verdict-banner")) {
            const urls = extractUrls(emailBody);
            const { sender, subject } = extractEmailMetadata();
            const text = (emailBody.innerText || "").substring(0, 3000);

            // Construct payload with real URLs, real sender, real subject, and body text
            const payload = {
                sender: sender || "Unknown",
                subject: subject || "",
                body: text,
                urls: urls,
                raw_email: null
            };

            fetch(`${BACKEND_URL}/analyze-email`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            })
            .then(res => res.json())
            .then(data => {
                injectVerdictBanner(emailBody.parentElement, data);
            })
            .catch(err => {
                console.warn("[MessageGuard] Backend offline or unreachable:", err);
            });
        }
    }

    // Debounced mutation observer to detect email navigation
    let debounceTimer = null;
    const observer = new MutationObserver(() => {
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(checkAndAnalyzeEmail, 600);
    });

    observer.observe(document.body, { childList: true, subtree: true });
})();
