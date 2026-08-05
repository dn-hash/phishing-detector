// Phishing Detector Extension Popup JS

const API_URL = 'http://localhost:5000/api';
let currentUrl = '';

// Elements
const elements = {
    statusContainer: document.getElementById('status-container'),
    urlText: document.getElementById('url-text'),
    meterCircle: document.getElementById('meter-circle'),
    scoreText: document.getElementById('score-text'),
    riskBadge: document.getElementById('risk-badge'),
    findingsList: document.getElementById('findings-list')
};

// Start
document.addEventListener('DOMContentLoaded', () => {
    // 1. Get current active tab url
    if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs && tabs[0]) {
                currentUrl = tabs[0].url;
                runAnalysis(currentUrl);
            } else {
                showError('ไม่สามารถดึง URL แท็บปัจจุบันได้');
            }
        });
    } else {
        // Fallback for testing extension popup in generic tab
        currentUrl = window.location.href;
        runAnalysis(currentUrl);
    }
});

async function runAnalysis(url) {
    elements.urlText.textContent = url;
    
    // Check connection to Flask backend
    let isConnected = false;
    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 1500);
        
        const response = await fetch(`${API_URL}/health`, { 
            method: 'GET', 
            signal: controller.signal 
        });
        clearTimeout(timeoutId);
        
        if (response.ok) {
            const data = await response.json();
            if (data.status === 'ok') {
                isConnected = true;
            }
        }
    } catch (e) {
        // Connection failed
    }

    let result;
    if (isConnected) {
        updateStatus('connected', '🤖 AI Mode');
        try {
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 3000);
            
            const response = await fetch(`${API_URL}/analyze`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: url }),
                signal: controller.signal
            });
            clearTimeout(timeoutId);
            
            if (response.ok) {
                result = await response.json();
            } else {
                throw new Error('API Error');
            }
        } catch (e) {
            result = localFallbackAnalysis(url);
            updateStatus('local', '🔌 Local Mode');
        }
    } else {
        updateStatus('local', '🔌 Local Mode');
        result = localFallbackAnalysis(url);
    }

    displayResults(result);
}

function updateStatus(status, text) {
    elements.statusContainer.className = `status ${status}`;
    const textEl = elements.statusContainer.querySelector('.status-text');
    if (textEl) textEl.textContent = text;
}

function displayResults(result) {
    // 1. Draw score value
    animateScore(result.score);
    
    // 2. Set circle offset
    const circumference = 188.4; // 2 * pi * r (r=30)
    const offset = circumference - (circumference * result.score / 100);
    elements.meterCircle.style.strokeDashoffset = offset;
    
    // 3. Set meter color
    const colors = {
        safe: '#10b981',
        low: '#22c55e',
        medium: '#f59e0b',
        high: '#f97316',
        danger: '#ef4444'
    };
    const levelColors = colors[result.level] || colors.medium;
    elements.meterCircle.style.stroke = levelColors;
    elements.scoreText.style.color = levelColors;
    
    // 4. Update Risk Badge
    const badgeConfigs = {
        safe: { icon: '✅', text: 'ปลอดภัย' },
        low: { icon: '🟢', text: 'เสี่ยงต่ำ' },
        medium: { icon: '🟡', text: 'เสี่ยงปานกลาง' },
        high: { icon: '🟠', text: 'เสี่ยงสูง' },
        danger: { icon: '🔴', text: 'อันตราย!' }
    };
    const badge = badgeConfigs[result.level] || badgeConfigs.medium;
    elements.riskBadge.className = `risk-badge ${result.level}`;
    elements.riskBadge.innerHTML = `
        <span class="badge-icon">${badge.icon}</span>
        <span class="badge-text">${badge.text}</span>
    `;

    // 5. Update Findings
    elements.findingsList.innerHTML = '';
    const findings = [...result.findings];
    
    if (result.backend_processed && result.model_confidence) {
        findings.unshift({
            type: 'positive',
            icon: '🤖',
            text: `วิเคราะห์โดยโมเดล AI (ความมั่นใจ ${Math.round(result.model_confidence * 100)}%)`
        });
    }

    findings.forEach(finding => {
        const item = document.createElement('div');
        item.className = `finding-item ${finding.type}`;
        item.innerHTML = `
            <span class="finding-icon">${finding.icon}</span>
            <span class="finding-text">${finding.text}</span>
        `;
        elements.findingsList.appendChild(item);
    });
}

function animateScore(targetScore) {
    let currentScore = 0;
    const duration = 800;
    const startTime = performance.now();
    
    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const easeOut = 1 - Math.pow(1 - progress, 3);
        
        currentScore = Math.round(targetScore * easeOut);
        elements.scoreText.textContent = currentScore;
        
        if (progress < 1) {
            requestAnimationFrame(update);
        }
    }
    requestAnimationFrame(update);
}

function showError(msg) {
    elements.urlText.textContent = msg;
    elements.findingsList.innerHTML = `
        <div class="finding-item negative">
            <span class="finding-icon">❌</span>
            <span class="finding-text">${msg}</span>
        </div>
    `;
}

// Lightweight local rule-based analysis for extension when offline
function localFallbackAnalysis(url) {
    const findings = [];
    let score = 0;
    
    let normalized = url.toLowerCase().trim();
    if (!normalized.startsWith('http://') && !normalized.startsWith('https://')) {
        normalized = 'https://' + normalized;
    }
    
    let parsed;
    try {
        parsed = new URL(normalized);
    } catch(e) {
        return {
            score: 50,
            level: 'medium',
            findings: [{ type: 'negative', icon: '❌', text: 'URL ไม่ถูกต้อง' }]
        };
    }
    
    const host = parsed.hostname;
    const path = parsed.pathname;
    
    // Check HTTPS
    if (parsed.protocol === 'https:') {
        findings.push({ type: 'positive', icon: '🔒', text: 'ใช้ HTTPS - เข้ารหัสข้อมูล' });
    } else {
        score += 20;
        findings.push({ type: 'negative', icon: '🔓', text: 'ไม่ใช้ HTTPS - ลิงก์ไม่ปลอดภัย' });
    }
    
    // Check IP
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
        score += 30;
        findings.push({ type: 'negative', icon: '🔢', text: 'ใช้ IP Address แทนชื่อโดเมน' });
    }
    
    // Check TLD
    const suspiciousTLDs = ['xyz', 'top', 'club', 'online', 'site', 'website', 'click', 'link', 'tk', 'ml', 'ga', 'cf'];
    const tld = host.split('.').pop();
    if (suspiciousTLDs.includes(tld)) {
        score += 20;
        findings.push({ type: 'warning', icon: '🌐', text: `ใช้ TLD มีความเสี่ยง (.${tld})` });
    }
    
    // Check Keywords
    const keywords = ['login', 'signin', 'verify', 'secure', 'update', 'account', 'password', 'banking', 'wallet'];
    const foundKeywords = keywords.filter(kw => normalized.includes(kw));
    if (foundKeywords.length > 0) {
        score += Math.min(foundKeywords.length * 8, 25);
        findings.push({ type: 'warning', icon: '⚠️', text: `พบคำน่าสงสัย: ${foundKeywords.join(', ')}` });
    }
    
    // Check Subdomain length
    const subdomains = host.split('.').length - 2;
    if (subdomains > 2) {
        score += 15;
        findings.push({ type: 'warning', icon: '📊', text: 'มี Subdomain หลายระดับ' });
    }
    
    // Safe List override
    const safeDomains = ['google.com', 'facebook.com', 'microsoft.com', 'apple.com', 'amazon.com', 'scb.co.th', 'kasikornbank.com'];
    const isSafe = safeDomains.some(d => host === d || host.endsWith('.' + d));
    if (isSafe) {
        score = Math.max(0, score - 45);
        findings.unshift({ type: 'positive', icon: '🏢', text: 'เป็นโดเมนที่คุ้นเคยและน่าเชื่อถือ' });
    }
    
    score = Math.min(100, Math.max(0, score));
    
    let level = 'safe';
    if (score <= 15) level = 'safe';
    else if (score <= 35) level = 'low';
    else if (score <= 55) level = 'medium';
    else if (score <= 75) level = 'high';
    else level = 'danger';
    
    return {
        url: url,
        score: score,
        level: level,
        findings: findings
    };
}
