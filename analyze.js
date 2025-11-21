(function () {
  const qs = new URLSearchParams(location.search);
  const urlParam = qs.get('url');

  const els = {
    noUrl: document.getElementById('no-url'),
    urlSummary: document.getElementById('url-summary'),
    displayUrl: document.getElementById('display-url'),
    checks: document.getElementById('checks'),
    riskLevel: document.getElementById('risk-level'),
    proceedLink: document.getElementById('proceed-link'),
    pasteBtn: document.getElementById('paste-btn'),
    copyBtn: document.getElementById('copy-btn'),
    reputationBtn: document.getElementById('reputation-btn'),
    reputationResult: document.getElementById('reputation-result'),
    manualUrl: document.getElementById('manual-url'),
    analyzeBtn: document.getElementById('analyze-btn'),
    resetBtn: document.getElementById('reset-btn'),
    resetBtnSummary: document.getElementById('reset-btn-summary'),
  };

  function isIPAddress(host) {
    return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ||
           /^\[[0-9a-fA-F:]+\]$/.test(host);
  }

  function hasPunycode(host) {
    return /(^|\.)xn--/.test(host);
  }

  function tld(host) {
    const parts = host.split('.');
    return parts.length > 1 ? parts[parts.length - 1].toLowerCase() : '';
  }

  function isUrlShortener(host) {
    const list = new Set([
      'bit.ly','t.co','goo.gl','ow.ly','is.gd','buff.ly','rebrand.ly','cutt.ly','rb.gy','tinyurl.com','shorturl.at','lnkd.in'
    ]);
    return list.has(host);
  }

  function suspiciousTLD(host) {
    const s = new Set(['zip','mov','tk','top','xyz','click','country','work','gq','ml','store','online','site','space','tech','live']);
    return s.has(tld(host));
  }

  function isEmailTrackingService(host) {
    const trackers = ['mandrillapp.com','sendgrid.net','mailgun.org','mailchimp.com','constantcontact.com','emailoctopus.com'];
    return trackers.some(t => host.includes(t));
  }

  function isFreeHostingService(host) {
    // Free hosting and subdomain services commonly abused
    const freeHosts = ['000webhostapp.com','weebly.com','wixsite.com','blogspot.com','wordpress.com',
                       'github.io','netlify.app','vercel.app','herokuapp.com','repl.co','glitch.me',
                       'web.app','firebaseapp.com','surge.sh','now.sh'];
    return freeHosts.some(h => host.endsWith(h));
  }

  function hasWebhookOrAPI(href) {
    // Webhook and API endpoints sometimes used for data exfiltration
    return /(webhook|api\/v[0-9]|callback|notify|trigger)\//.test(href.toLowerCase());
  }

  function hasBase64OrEncodedParams(href) {
    // Check for base64-like patterns or very long encoded parameters
    return /[?&#]([^=&]+)=([A-Za-z0-9+\/]{40,}|eyJ[A-Za-z0-9_-]+)/i.test(href);
  }

  function hasSuspiciousSubdomain(host) {
    const parts = host.split('.');
    if (parts.length <= 2) return false;
    // Check for suspicious patterns in subdomain
    const subdomain = parts.slice(0, -2).join('.');
    return /(verify|secure|login|account|update|confirm|auth|signin|portal|banking|payment)/i.test(subdomain);
  }

  function hasMultipleDomainLevels(host) {
    // More than 3 levels can indicate subdomain abuse
    return host.split('.').length > 4;
  }

  function containsTrackingPattern(href) {
    return /(track|click|open|redirect|link|goto|redir|proxy)\//.test(href.toLowerCase());
  }

  function hasExcessiveHashFragment(href) {
    const hashPart = href.split('#')[1];
    return hashPart && hashPart.length > 50;
  }

  function hasMixedScripts(host) {
    // Detect mixing of Latin, Cyrillic, and Greek characters (homoglyph attack)
    const hasLatin = /[a-zA-Z]/.test(host);
    const hasCyrillic = /[\u0400-\u04FF]/.test(host); // Cyrillic Unicode range
    const hasGreek = /[\u0370-\u03FF]/.test(host); // Greek Unicode range
    
    // If more than one script is present, it's suspicious
    const scriptCount = [hasLatin, hasCyrillic, hasGreek].filter(Boolean).length;
    return scriptCount > 1;
  }

  function isTyposquatting(host) {
    // Common typosquatting targets
    const targets = [
      'google','facebook','amazon','microsoft','apple','netflix','paypal','twitter','instagram',
      'linkedin','ebay','dropbox','spotify','adobe','yahoo','github','reddit','youtube',
      'tiktok','zoom','slack','telegram','whatsapp','bankid','swish','klarna'
    ];
    
    for (const target of targets) {
      // Check for common typos: doubled letters, swapped characters, missing letters
      const pattern = new RegExp(target.split('').map((c,i) => {
        // Allow one character to be wrong/doubled/missing
        return `${c}{1,2}|[a-z]?${c}`;
      }).join(''), 'i');
      
      if (host.includes(target) && host !== target && !host.endsWith(`.${target}.com`)) {
        // Suspicious if brand name appears but isn't the main domain
        return target;
      }
    }
    return null;
  }

  function hasDataURL(href) {
    // Data URLs can encode malicious content
    return /^data:/i.test(href);
  }

  function hasSuspiciousKeywords(href) {
    // Keywords often used in phishing
    return /(suspended|locked|unusual[-_]activity|expire|urgent|immediate|action[-_]required|claim|prize|winner|refund|tax[-_]return)/i.test(href);
  }

  function hasExcessiveDashes(host) {
    // Multiple dashes often indicate generated/suspicious domains
    return (host.match(/-/g) || []).length >= 3;
  }

  function hasNumbersInTLD(host) {
    // TLDs don't have numbers - this catches malformed or deceptive URLs
    const domain = tld(host);
    return /\d/.test(domain);
  }

  function hasRepeatedChars(host) {
    // Excessive repeated characters (e.g., gooogle.com, amazoon.com)
    return /([a-z])\1{2,}/i.test(host);
  }

  function hasAt(url) {
    return /@/.test(url);
  }

  function isHttp(u) {
    return u.protocol === 'http:';
  }

  function tooLong(uStr) {
    return uStr.length > 200;
  }

  function tooManyParams(u) {
    try {
      const sp = new URL(u).searchParams;
      let count = 0;
      for (const _ of sp) count++;
      return count >= 8;
    } catch { return false; }
  }

  function looksPhishy(host) {
    // Digits mixed with letters in host can be deceptive
    return /[0-9].*[a-z]|[a-z].*[0-9]/i.test(host);
  }

  function assess(u) {
    const issues = [];
    const host = u.hostname.toLowerCase();
    const href = u.href;

    // Critical warnings
    if (isHttp(u)) issues.push(['warning','Uses http, not https — unencrypted connection']);
    if (isIPAddress(host)) issues.push(['warning','Direct IP address instead of domain — highly suspicious']);
    if (hasPunycode(host)) issues.push(['warning','Internationalized (punycode) domain — check carefully']);
    if (hasAt(href)) issues.push(['warning','Contains @ symbol which can hide the real destination']);
    
    // Email tracking and redirect services (HIGH RISK)
    if (isEmailTrackingService(host)) {
      issues.push(['warning','Email tracking/redirect service detected — destination hidden']);
      if (containsTrackingPattern(href)) {
        issues.push(['warning','Contains tracking path — likely email campaign or phishing']);
      }
    }

    // Free hosting services (higher risk for temporary phishing sites)
    if (isFreeHostingService(host)) {
      issues.push(['info','Free hosting/subdomain service — verify legitimacy']);
    }

    // Webhook or API endpoints
    if (hasWebhookOrAPI(href)) {
      issues.push(['info','Contains webhook or API endpoint — may collect data']);
    }
    
    // Suspicious TLDs and patterns
    if (suspiciousTLD(host)) issues.push(['warning',`Suspicious TLD .${tld(host)} — commonly used in phishing`]);
    if (hasSuspiciousSubdomain(host)) issues.push(['warning','Suspicious subdomain (verify/secure/login) — possible impersonation']);
    if (hasMultipleDomainLevels(host)) issues.push(['info','Multiple subdomain levels — verify legitimacy']);
    if (looksPhishy(host)) issues.push(['warning','Host mixes letters and numbers — potentially deceptive']);
    
    // URL shorteners
    if (isUrlShortener(host)) issues.push(['warning','URL shortener — real destination completely hidden']);
    
    // Encoded and obfuscated parameters
    if (hasBase64OrEncodedParams(href)) issues.push(['warning','Contains base64 or heavily encoded parameters — may hide payload']);
    if (tooManyParams(href)) issues.push(['warning','Excessive query parameters — suspicious complexity']);
    if (tooLong(href)) issues.push(['warning','Extremely long URL — often used to hide malicious content']);
    if (hasExcessiveHashFragment(href)) issues.push(['info','Long URL fragment — may contain tracking data']);
    
    // Non-ASCII characters and mixed scripts (homograph attacks)
    if (hasMixedScripts(host)) {
      issues.push(['warning','Mixes Latin/Cyrillic/Greek characters — homoglyph attack detected']);
    } else if (/[^\x00-\x7F]/.test(host)) {
      issues.push(['warning','Contains non-ASCII characters — possible homograph attack']);
    }

    // Typosquatting detection
    const typoTarget = isTyposquatting(host);
    if (typoTarget) {
      issues.push(['warning',`Possible typosquatting of "${typoTarget}" — verify domain carefully`]);
    }

    // Data URLs
    if (hasDataURL(href)) {
      issues.push(['warning','Data URL detected — can encode malicious content directly']);
    }

    // Suspicious keywords
    if (hasSuspiciousKeywords(href)) {
      issues.push(['warning','Contains phishing keywords (suspended/urgent/verify) — social engineering']);
    }

    // Excessive dashes or repeated characters
    if (hasExcessiveDashes(host)) {
      issues.push(['info','Multiple dashes in domain — often auto-generated or suspicious']);
    }
    if (hasRepeatedChars(host)) {
      issues.push(['warning','Domain has repeated characters — possible typosquatting']);
    }

    // Numbers in TLD
    if (hasNumbersInTLD(host)) {
      issues.push(['warning','Numbers in top-level domain — malformed or deceptive URL']);
    }

    // Unusual port
    if (u.port && u.port !== '80' && u.port !== '443') issues.push(['warning',`Non-standard port :${u.port} — unusual configuration`]);

    // Suspicious file extensions
    if (/\.(apk|exe|msi|bat|scr|pkg|dmg|zip|rar|js|vbs|cmd|tar)(\?|#|$)/i.test(u.pathname)) {
      issues.push(['warning','Link downloads executable or archive file — high malware risk']);
    }

    // Redirect or credential-related params
    if (/(redirect|url|target|dest|destination|next|return|r|u|goto|link)=/i.test(u.search)) {
      issues.push(['warning','Contains redirect parameter — may lead to unexpected destination']);
    }
    if (/(password|pass|pwd|token|otp|code|session|login|verify|auth|signin|account|credential)/i.test(u.search + u.pathname)) {
      issues.push(['warning','Mentions authentication/credentials — possible phishing']);
    }
    
    // Tracking patterns
    if (containsTrackingPattern(href) && !isEmailTrackingService(host)) {
      issues.push(['info','URL path suggests tracking or redirection']);
    }

    const warnings = issues.filter(i => i[0] === 'warning').length;
    const infos = issues.filter(i => i[0] === 'info').length;

    let level = 'Low risk';
    let cls = 'pill ok';
    
    // Stricter risk thresholds
    if (warnings >= 4) { 
      level = 'High risk'; 
      cls = 'pill danger'; 
    }
    else if (warnings >= 2 || (warnings >= 1 && infos >= 2)) { 
      level = 'Medium risk'; 
      cls = 'pill warn'; 
    }
    else if (warnings >= 1 || infos >= 2) {
      level = 'Medium risk';
      cls = 'pill warn';
    }

    return { issues, level, cls };
  }

  // Simple Swedish brand patterns for typo detection
  const swedishBrands = ['bankid','swedbank','nordea','klarna','handelsbanken','skatteverket'];
  function brandTypo(host){
    for(const brand of swedishBrands){
      if(host.includes(brand)){
        // if digits near brand or extra suspicious suffix
        if(/\d/.test(host.replace(brand,'')) || /-secure|-verify|login|account/.test(host.replace(brand,''))){
          return brand;
        }
      }
    }
    return null;
  }

  function render(uStr) {
    let u;
    try {
      u = new URL(uStr);
    } catch {
      els.noUrl.classList.remove('hidden');
      els.urlSummary.classList.add('hidden');
      return;
    }

    // Block protocols other than http/https by default
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      els.noUrl.classList.add('hidden');
      els.urlSummary.classList.remove('hidden');
      els.displayUrl.textContent = u.href;
      els.riskLevel.innerHTML = '<span class="pill danger">High risk</span>';
      els.checks.innerHTML = '';
      const li = document.createElement('li');
      li.className = 'warning';
      li.textContent = `Blocked protocol ${u.protocol} — only http/https links are recommended`;
      els.checks.appendChild(li);
      els.proceedLink.removeAttribute('href');
      return;
    }

    els.noUrl.classList.add('hidden');
    els.urlSummary.classList.remove('hidden');

    els.displayUrl.textContent = u.href;

    // Show analyzing pill first
    els.riskLevel.innerHTML = '<span class="pill loading" data-i18n="status.analyzing">Analyzing…</span>';
    els.checks.innerHTML = '';

    const heuristics = assess(u);
    const brandSuspicious = brandTypo(u.hostname.toLowerCase());
    for (const [type, text] of heuristics.issues) {
      const li = document.createElement('li');
      li.className = type;
      li.textContent = text;
      els.checks.appendChild(li);
    }
    if(brandSuspicious){
      const li = document.createElement('li');
      li.className = 'warning';
      li.textContent = `Potential deceptive use of Swedish brand: ${brandSuspicious}`;
      els.checks.appendChild(li);
    }

    els.proceedLink.href = u.href;

    // Now fetch reputation before finalizing risk level
    integratedReputation(u.href, heuristics);
  }

  if (urlParam) {
    render(urlParam);
  }

  els.pasteBtn?.addEventListener('click', async () => {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        if(els.manualUrl){
          els.manualUrl.value = txt.trim();
          triggerAnalyze(txt.trim());
        } else {
          const next = new URL(location.href);
          next.searchParams.set('url', txt.trim());
          location.href = next.toString();
        }
      }
    } catch {
      alert('Could not read clipboard. Paste the link into the address bar as ?url=…');
    }
  });

  els.copyBtn?.addEventListener('click', async () => {
    const val = els.displayUrl?.textContent || '';
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      els.copyBtn.classList.add('success');
      setTimeout(() => els.copyBtn.classList.remove('success'), 1200);
    } catch {}
  });

  async function reputationCheck(urlStr){
    els.reputationResult.textContent = 'Checking...';
    try {
      const ep = `/api/reputation?url=${encodeURIComponent(urlStr)}`;
      const resp = await Promise.race([
        fetch(ep),
        new Promise((_,rej)=>setTimeout(()=>rej(new Error('timeout')),6000))
      ]);
      if(!resp || !resp.ok){
        els.reputationResult.textContent = 'Reputation service unavailable';
        return;
      }
      const data = await resp.json();
      els.reputationResult.textContent = `Reputation: ${data.status} ${data.details?'- '+data.details:''}`;
      if(data.status === 'malicious'){
        const li = document.createElement('li');
        li.className = 'warning';
        li.textContent = 'Reputation service flagged this URL.';
        els.checks.appendChild(li);
        els.riskLevel.innerHTML = '<span class="pill danger">High risk</span>';
      }
    } catch (e){
      els.reputationResult.textContent = 'Could not reach reputation API';
    }
  }
  // Also update integratedReputation to use only /api/reputation
  async function integratedReputation(urlStr, heuristics){
    try {
      const ep = `/api/reputation?url=${encodeURIComponent(urlStr)}`;
      const resp = await Promise.race([
        fetch(ep),
        new Promise((_,rej)=>setTimeout(()=>rej(new Error('timeout')),6000))
      ]);
      if(!resp || !resp.ok){
        els.reputationResult.textContent = (document.querySelector('[data-i18n="status.reputationFail"]')?.textContent) || 'Reputation unavailable';
        finalizeRisk(heuristics,null);
        return;
      }
      const data = await resp.json();
      // UI: Show which source flagged the URL
      let repMsg = `Reputation: ${data.status}`;
      if (data.sources && data.sources.urlhaus && data.sources.urlhaus.flagged) {
        repMsg += ' (URLhaus)';
      }
      if (data.details) repMsg += ` - ${data.details}`;
      els.reputationResult.textContent = repMsg;
      if(data.sources && data.sources.urlhaus && data.sources.urlhaus.flagged){
        const li = document.createElement('li');
        li.className = 'warning';
        li.textContent = 'URLhaus flagged this URL as malicious.';
        els.checks.appendChild(li);
      }
      if(data.status === 'suspicious' && !(data.sources && data.sources.urlhaus && data.sources.urlhaus.flagged)){
        const li = document.createElement('li');
        li.className = 'warning';
        li.textContent = 'Suspicious brand or pattern detected.';
        els.checks.appendChild(li);
      }
      finalizeRisk(heuristics, data);
    } catch (e){
      els.reputationResult.textContent = 'Reputation error';
      finalizeRisk(heuristics,null);
    }
  }

  els.reputationBtn?.addEventListener('click', () => {
    const val = els.displayUrl?.textContent || '';
    if(val) reputationCheck(val);
  });

  function finalizeRisk(heuristics, rep){
    // Base from heuristics
    let level = heuristics.level;
    let cls = heuristics.cls;
    if(rep){
      if(rep.status === 'malicious') { level = 'High risk'; cls = 'pill danger'; }
      else if(rep.status === 'suspicious' && level !== 'High risk') { level = 'High risk'; cls = 'pill danger'; }
      else if(rep.status === 'clean' && level === 'Low risk') { level = 'Low risk'; cls = 'pill ok'; }
    }
    els.riskLevel.innerHTML = `<span class="${cls}">${level}</span>`;
  }

  async function integratedReputation(urlStr, heuristics){
    try {
      const endpoints = [
        `/api/reputation?url=${encodeURIComponent(urlStr)}`,
        `/.netlify/functions/reputation?url=${encodeURIComponent(urlStr)}`,
        `/reputation?url=${encodeURIComponent(urlStr)}`
      ];
      let resp;
      for (const ep of endpoints){
        try {
          resp = await Promise.race([
            fetch(ep),
            new Promise((_,rej)=>setTimeout(()=>rej(new Error('timeout')),6000))
          ]);
          if(resp && resp.ok) break;
        } catch { }
      }
      if(!resp || !resp.ok){
        els.reputationResult.textContent = (document.querySelector('[data-i18n="status.reputationFail"]')?.textContent) || 'Reputation unavailable';
        finalizeRisk(heuristics,null);
        return;
      }
      const data = await resp.json();
      els.reputationResult.textContent = `Reputation: ${data.status}${data.details? ' - '+data.details:''}`;
      if(data.status === 'malicious'){
        const li = document.createElement('li');
        li.className = 'warning';
        li.textContent = 'Reputation service flagged this URL.';
        els.checks.appendChild(li);
      } else if(data.status === 'suspicious') {
        const li = document.createElement('li');
        li.className = 'warning';
        li.textContent = 'Suspicious brand or pattern detected by reputation service.';
        els.checks.appendChild(li);
      }
      finalizeRisk(heuristics, data);
    } catch (e){
      els.reputationResult.textContent = 'Reputation error';
      finalizeRisk(heuristics,null);
    }
  }

  function triggerAnalyze(val){
    if(!val) return;
    let raw = val.trim();
    // If missing a scheme, assume https
    if(!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) {
      raw = 'https://' + raw;
    }
    // update URL without reload
    const next = new URL(location.href);
    next.searchParams.set('url', raw);
    history.replaceState({}, '', next.toString());
    render(raw);
  }

  els.analyzeBtn?.addEventListener('click', () => {
    triggerAnalyze(els.manualUrl?.value);
  });

  els.manualUrl?.addEventListener('keydown', (e) => {
    if(e.key === 'Enter'){
      e.preventDefault();
      triggerAnalyze(els.manualUrl.value);
    }
  });

  function resetAll(){
    // Clear query param
    const next = new URL(location.href);
    next.searchParams.delete('url');
    history.replaceState({}, '', next.toString());
    // Reset UI
    els.urlSummary.classList.add('hidden');
    els.noUrl.classList.remove('hidden');
    els.displayUrl.textContent = '';
    els.checks.innerHTML = '';
    els.riskLevel.innerHTML = '';
    els.reputationResult.textContent = '';
    if(els.manualUrl) els.manualUrl.value = '';
  }

  els.resetBtn?.addEventListener('click', resetAll);
  els.resetBtnSummary?.addEventListener('click', resetAll);
})();
