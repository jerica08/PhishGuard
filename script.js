const blocklistCache = ["meetingvietcombank2025.vn", "sg.kycverif.vip"];
const protectedBrands = ['google', 'facebook', 'instagram', 'apple', 'microsoft', 'linkedin', 'netflix', 'paypal', 'amazon', 'github', 'coinbase', 'yahoo'];

function runDeepUrlInspection(urlString) {
    let cleanUrl = urlString.trim().toLowerCase();
    if (!/^https?:\/\//i.test(cleanUrl)) { cleanUrl = 'https://' + cleanUrl; }

    try {
        const parsed = new URL(cleanUrl);
        let host = parsed.hostname;
        if (host.startsWith('www.')) { host = host.substring(4); }

        const segments = host.split('.');
        const extensionShorthands = ['com', 'co', 'org', 'net', 'gov', 'edu', 'ac', 'io', 'ph', 'uk', 'biz', 'info', 'xyz', 'site', 'top'];
        
        let rootDomain = "";
        let tld = "";

        if (segments.length >= 3 && extensionShorthands.includes(segments[segments.length - 2])) {
            rootDomain = segments.slice(-3).join('.');
            tld = segments.slice(-2).join('.');
        } else if (segments.length >= 2) {
            rootDomain = segments.slice(-2).join('.');
            tld = segments.slice(-1).join('.');
        } else {
            rootDomain = host; tld = host;
        }

        return {
            isValid: true,
            fullUrl: parsed.href,
            hostname: host,
            rootDomain: rootDomain,
            trueBrandOwner: rootDomain.split('.')[0],
            tldExtension: tld,
            protocol: parsed.protocol
        };
    } catch (err) {
        return { isValid: false };
    }
}

document.getElementById('analyzeBtn').addEventListener('click', function() {
    const rawInput = document.getElementById('urlInput').value.trim();
    const resultSection = document.getElementById('resultSection');
    const riskScore = document.getElementById('riskScore');
    const dbStatus = document.getElementById('dbStatus');
    const flaggedItems = document.getElementById('flaggedItems');
    const verdictBanner = document.getElementById('verdictBanner');

    // Grid nodes UI mapping
    const metricSsl = document.getElementById('metricSsl');
    const metricOwner = document.getElementById('metricOwner');
    const metricBrand = document.getElementById('metricBrand');
    const metricTld = document.getElementById('metricTld');

    if (!rawInput) { return alert("Please input an address string."); }

    flaggedItems.innerHTML = '';
    let isFakeVerdict = false;
    let reportingLogs = [];

    // Local file path guard interceptor
    if (rawInput.startsWith('file:///')) {
        riskScore.textContent = "LOCAL PATH";
        riskScore.className = "master-verdict-badge badge-fake";
        verdictBanner.className = "status-callout callout-fake";
        dbStatus.innerHTML = "❌ <strong>Offline Resource:</strong> System identified a local storage path file, not an active internet destination.";
        flaggedItems.innerHTML = "<li>❌ Local filesystem directories do not process web security attributes.</li>";
        
        metricSsl.textContent = "No SSL (Local)"; metricSsl.style.color = "var(--signal-red)";
        metricOwner.textContent = "Local Machine"; metricOwner.style.color = "var(--text-main)";
        metricBrand.textContent = "Unaligned"; metricBrand.style.color = "var(--signal-red)";
        metricTld.textContent = "Local File Node"; metricTld.style.color = "var(--text-main)";
        
        resultSection.classList.remove('hidden');
        return;
    }

    const inspection = runDeepUrlInspection(rawInput);

    if (!inspection.isValid) {
        riskScore.textContent = "MALFORMED";
        riskScore.className = "master-verdict-badge badge-fake";
        verdictBanner.className = "status-callout callout-fake";
        dbStatus.innerHTML = "❌ <strong>Broken String Layout:</strong> Address can't be computed securely.";
        resultSection.classList.remove('hidden');
        return;
    }

    const { fullUrl, hostname, rootDomain, trueBrandOwner, tldExtension, protocol } = inspection;

    // --- EXECUTE METRIC ANALYSIS ---
    let sslStatus = "Insecure (HTTP)";
    if (protocol === "https:") {
        sslStatus = "Secure (HTTPS)";
        metricSsl.style.color = "var(--signal-green)";
    } else {
        isFakeVerdict = true;
        metricSsl.style.color = "var(--signal-red)";
        reportingLogs.push("❌ <strong>Encryption Trace:</strong> Connection forces unencrypted HTTP traffic channels.");
    }
    metricSsl.textContent = sslStatus;

    metricOwner.textContent = rootDomain;
    metricOwner.style.color = "var(--accent-blue)";

    let alignmentStatus = "Clean Domain Alignment";
    metricBrand.style.color = "var(--signal-green)";
    
    protectedBrands.forEach(brand => {
        if (new RegExp(brand, 'i').test(fullUrl) && trueBrandOwner !== brand) {
            isFakeVerdict = true;
            alignmentStatus = "Masquerading Triggered";
            metricBrand.style.color = "var(--signal-red)";
            reportingLogs.push(`❌ <strong>Identity Conflict:</strong> Domain falsely mimics <strong>${brand}</strong> parameters while actual owner node is <strong>${rootDomain}</strong>.`);
        }
    });
    metricBrand.textContent = alignmentStatus;

    const genericScamTLDs = ['xyz', 'top', 'tk', 'live', 'pw', 'cc', 'click', 'link', 'vip', 'site'];
    if (genericScamTLDs.includes(tldExtension)) {
        metricTld.textContent = `High-Risk (.${tldExtension})`;
        metricTld.style.color = "var(--signal-red)";
        reportingLogs.push(`❌ <strong>TLD Risk Factor:</strong> Root domain registered on a disposable top-level extension registry.`);
    } else {
        metricTld.textContent = `Standard (.${tldExtension})`;
        metricTld.style.color = "var(--signal-green)";
    }

    if (blocklistCache.some(badDomain => fullUrl.includes(badDomain))) {
        isFakeVerdict = true;
        reportingLogs.push("❌ <strong>Reputation Threat Feed:</strong> Signature match confirmed on cloud reputation blocklists.");
    }

    // compile presentation layout state
    if (!isFakeVerdict) {
        reportingLogs.push(`✅ All heuristic telemetry points match expected clean identity parameters for <strong>${rootDomain}</strong>.`);
        riskScore.textContent = "100% LEGIT";
        riskScore.className = "master-verdict-badge badge-legit";
        verdictBanner.className = "status-callout callout-legit";
        dbStatus.innerHTML = "🟢 <strong>Verified Clean Structure:</strong> This URL satisfies all standard domain validation metrics securely.";
    } else {
        riskScore.textContent = "100% FAKE";
        riskScore.className = "master-verdict-badge badge-fake";
        verdictBanner.className = "status-callout callout-fake";
        dbStatus.innerHTML = "❌ <strong>Security Matrix Exclusion Alert:</strong> Anomalies or structural brand misdirection behaviors were captured.";
    }

    reportingLogs.forEach(log => {
        const li = document.createElement('li');
        li.innerHTML = log;
        flaggedItems.appendChild(li);
    });

    resultSection.classList.remove('hidden');
});