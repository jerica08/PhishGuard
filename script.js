// 1. Registered Safe Targets Matrix
const verifiedBrands = {
    'coinbase': 'coinbase.com',
    'paypal': 'paypal.com',
    'google': 'google.com',
    'netflix': 'netflix.com',
    'microsoft': 'microsoft.com'
};

// 2. Mock PhishTank Cache Reference
const phishtankCache = [
    { "url": "https://meetingvietcombank2025.vn", "target": "Vietcombank" },
    { "url": "https://sg.kycverif.vip/00", "target": "Crypto Wallet Shell" }
];

document.getElementById('analyzeBtn').addEventListener('click', function() {
    let inputUrl = document.getElementById('urlInput').value.trim();
    const resultSection = document.getElementById('resultSection');
    const dbStatus = document.getElementById('dbStatus');
    const flaggedItems = document.getElementById('flaggedItems');
    const riskScore = document.getElementById('riskScore');

    // Clean previous evaluations
    flaggedItems.innerHTML = '';
    let finalVerdict = "UNKNOWN"; 
    let structuralWarnings = [];

    if (!inputUrl) {
        alert("Please enter a URL to test.");
        return;
    }

    // Standardize structure for handling
    if (!/^https?:\/\//i.test(inputUrl)) { 
        inputUrl = 'https://' + inputUrl; 
    }

    try {
        const parsed = new URL(inputUrl);
        const hostname = parsed.hostname.toLowerCase();

        // --- CHECK A: PHISHTANK DATABASE CHECK ---
        let isBlacklisted = phishtankCache.some(item => inputUrl.toLowerCase().includes(item.url.toLowerCase()));
        if (isBlacklisted) {
            finalVerdict = "FAKE";
            structuralWarnings.push("🚨 <strong>Database Flag:</strong> This link matches explicit threat intelligence logs on PhishTank.");
        }

        // --- CHECK B: SUBDOMAIN & BRAND SQUATTING ---
        Object.keys(verifiedBrands).forEach(brandKey => {
            const officialDomain = verifiedBrands[brandKey];

            if (hostname.includes(brandKey)) {
                // If brand name exists, verify it terminates with the authorized domain
                if (!hostname.endsWith(officialDomain) && !hostname.endsWith('.' + officialDomain)) {
                    finalVerdict = "FAKE";
                    structuralWarnings.push(`🚨 <strong>Deceptive Hostname:</strong> Uses the keyword "<strong>${brandKey}</strong>" but resolves to a third-party root domain (<strong>${hostname}</strong>). Official domain is <strong>${officialDomain}</strong>.`);
                }
            }
        });

        // --- CHECK C: CONNECTION SECURITY ---
        if (parsed.protocol === 'http:') {
            if (finalVerdict !== "FAKE") finalVerdict = "SUSPICIOUS";
            structuralWarnings.push("⚠️ <strong>Unencrypted Delivery:</strong> The link requests unencrypted clear-text HTTP traffic.");
        }

        // --- CHECK D: VERIFY AUTHENTICITY MATCHES ---
        Object.values(verifiedBrands).forEach(officialDomain => {
            if (hostname === officialDomain || hostname.endsWith('.' + officialDomain)) {
                if (finalVerdict !== "FAKE") {
                    finalVerdict = "VERIFIED_LEGIT";
                }
            }
        });

    } catch(e) {
        finalVerdict = "INVALID";
        structuralWarnings.push("❌ <strong>Parsing Error:</strong> Structural configuration could not map correctly as a standard web format.");
    }

    // --- RENDER PIPELINE TO VISUAL LAYOUT ---
    if (finalVerdict === "FAKE") {
        riskScore.textContent = "VERDICT: 🚨 FAKE / PHISHING WEBSITE WARNING";
        riskScore.className = "risk-badge risk-high";
        dbStatus.innerHTML = "❌ Unknown third-party hosting malicious variants mimicking targeted systems.";
    } 
    else if (finalVerdict === "SUSPICIOUS") {
        riskScore.textContent = "VERDICT: ⚠️ UNVERIFIED SECURE PATH";
        riskScore.className = "risk-badge risk-med";
        dbStatus.innerHTML = "⚠️ Infrastructure lacks standard transactional data protections.";
    } 
    else if (finalVerdict === "VERIFIED_LEGIT") {
        riskScore.textContent = "VERDICT: ✅ VERIFIED OFFICIAL DOMAIN";
        riskScore.className = "risk-badge risk-low";
        dbStatus.innerHTML = "✅ Matches official recognized organizational structural records.";
        structuralWarnings.push("✨ Clean structural mapping checked.");
    }
    else {
        riskScore.textContent = "VERDICT: NOT PRESENT IN INTEL FEED";
        riskScore.className = "risk-badge risk-low"; 
        dbStatus.innerHTML = "✅ This specific URL layout is not logged inside your current PhishTank index snapshot.";
        structuralWarnings.push("• No basic URL architectural flags detected.");
    }

    // Output all collected metrics to DOM list
    structuralWarnings.forEach(text => {
        const li = document.createElement('li');
        li.innerHTML = text;
        flaggedItems.appendChild(li);
    });

    // Unhide panel view smoothly
    resultSection.classList.remove('hidden');
});