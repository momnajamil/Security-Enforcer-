// ==============================
// SECURITY ENFORCER - CONTENT SCRIPT
// ==============================

// GLOBAL INSTANCE
let passwordAnalyzer = null;

// ------------------------------
// PASSWORD ANALYZER CLASS
// ------------------------------
class PasswordAnalyzer {
    constructor() {
        this.commonPasswords = [
            'password', '123456', '12345678', 'qwerty', 'abc123',
            'monkey', 'letmein', 'trustno1', 'dragon', 'baseball',
            'iloveyou', 'master', 'sunshine', 'welcome', 'admin',
            'login', 'passw0rd', '12345', 'password1'
        ];

        this.patterns = {
            sequential: /(abc|bcd|cde|def|123|234|345|456|567|678|789)/i,
            repeating: /(.)\1{2,}/,
            keyboard: /(qwert|asdfg|zxcvb)/i,
            datePattern: /\b\d{2}[\/\-]\d{2}[\/\-]\d{2,4}\b/
        };
    }

    analyze(password) {
        if (!password) {
            return {
                score: 0,
                feedback: ['Password cannot be empty'],
                level: 'very-weak'
            };
        }

        let score = 0;
        const feedback = [];

        // length-based scoring
        if (password.length >= 8) score += 10;
        if (password.length >= 12) score += 10;
        if (password.length >= 16) score += 10;
        else if (password.length < 8) feedback.push('Too short (min 8 chars)');

        // character variety
        if (/[a-z]/.test(password)) score += 10; else feedback.push('Add lowercase letters');
        if (/[A-Z]/.test(password)) score += 10; else feedback.push('Add uppercase letters');
        if (/[0-9]/.test(password)) score += 10; else feedback.push('Add numbers');
        if (/[^A-Za-z0-9]/.test(password)) score += 10; else feedback.push('Add special characters');

        // check patterns
        if (this.isCommonPassword(password)) {
            score -= 30;
            feedback.push('This password is too common');
        }

        const pattern = this.detectPattern(password);
        if (pattern) {
            score -= 15;
            feedback.push(`Contains ${pattern} pattern`);
        }

        // entropy approximation
        const entropy = this.estimateEntropy(password);
        if (entropy > 50) score += 20;
        else if (entropy > 30) score += 10;

        score = Math.max(0, Math.min(100, score));

        const level = this.getStrengthLabel(score);

        return {
            score,
            feedback,
            level
        };
    }

    estimateEntropy(password) {
        let charSet = 0;
        if (/[a-z]/.test(password)) charSet += 26;
        if (/[A-Z]/.test(password)) charSet += 26;
        if (/[0-9]/.test(password)) charSet += 10;
        if (/[^A-Za-z0-9]/.test(password)) charSet += 32;
        return Math.log2(Math.pow(charSet, password.length));
    }

    isCommonPassword(password) {
        const lower = password.toLowerCase();
        return this.commonPasswords.some(p => lower.includes(p));
    }

    detectPattern(password) {
        for (let [type, regex] of Object.entries(this.patterns)) {
            if (regex.test(password)) return type;
        }
        return null;
    }

    getStrengthLabel(score) {
        if (score >= 80) return 'strong';
        if (score >= 60) return 'good';
        if (score >= 40) return 'medium';
        if (score >= 20) return 'weak';
        return 'very-weak';
    }
}

// ------------------------------
// INITIALIZATION
// ------------------------------
function initSecurityEnforcer() {
    if (passwordAnalyzer) return; // prevent double init
    passwordAnalyzer = new PasswordAnalyzer();

    monitorPasswordFields();
    observeDynamicFields();

    console.log('[Security Enforcer] Content script initialized');
}

// ------------------------------
// MONITOR PASSWORD FIELDS
// ------------------------------
function monitorPasswordFields() {
    document.querySelectorAll('input[type="password"]').forEach(input => {
        attachAnalyzer(input);
    });

    document.addEventListener('input', e => {
        if (e.target.type === 'password') analyzePassword(e.target);
    });
}

function attachAnalyzer(input) {
    input.addEventListener('input', () => analyzePassword(input));
    input.addEventListener('focus', () => analyzePassword(input));
}

function analyzePassword(input) {
    const value = input.value.trim();
    if (!value) return;

    const analysis = passwordAnalyzer.analyze(value);
    displayPasswordFeedback(input, analysis);

    chrome.runtime.sendMessage({
        action: 'passwordAnalyzed',
        data: analysis
    });
}

// ------------------------------
// DISPLAY VISUAL FEEDBACK
// ------------------------------
function displayPasswordFeedback(input, analysis) {
    let indicator = input.parentElement.querySelector('.se-password-indicator');
    if (indicator) indicator.remove();

    const div = document.createElement('div');
    div.className = 'se-password-indicator';
    div.style.cssText = `
        margin-top: 8px;
        padding: 10px;
        border-radius: 8px;
        font-size: 13px;
        font-family: system-ui, sans-serif;
        box-shadow: 0 1px 5px rgba(0,0,0,0.1);
    `;

    let colors = {
        'strong': ['#d1fae5', '#065f46'],
        'good': ['#dbeafe', '#1e40af'],
        'medium': ['#fef3c7', '#92400e'],
        'weak': ['#fee2e2', '#991b1b'],
        'very-weak': ['#fef2f2', '#7f1d1d']
    };

    const [bg, color] = colors[analysis.level] || colors['very-weak'];
    div.style.background = bg;
    div.style.color = color;

    div.innerHTML = `
        <div><strong>${analysis.level.toUpperCase()} PASSWORD</strong> (${analysis.score}/100)</div>
        <div style="background: rgba(0,0,0,0.1); height: 6px; border-radius: 3px; margin: 6px 0;">
            <div style="width: ${analysis.score}%; height: 100%; background: ${color}; transition: width 0.3s;"></div>
        </div>
        <ul style="font-size: 12px; margin: 0; padding-left: 16px;">
            ${analysis.feedback.slice(0, 3).map(fb => `<li>${fb}</li>`).join('')}
        </ul>
    `;

    input.parentElement.appendChild(div);
}

// ------------------------------
// DYNAMIC DOM OBSERVER
// ------------------------------
function observeDynamicFields() {
    const observer = new MutationObserver(mutations => {
        for (let m of mutations) {
            m.addedNodes.forEach(node => {
                if (node.nodeType === 1) {
                    if (node.tagName === 'INPUT' && node.type === 'password') {
                        attachAnalyzer(node);
                    } else {
                        node.querySelectorAll?.('input[type="password"]').forEach(attachAnalyzer);
                    }
                }
            });
        }
    });

    observer.observe(document.body, { childList: true, subtree: true });
}

// ------------------------------
// INIT
// ------------------------------
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initSecurityEnforcer);
} else {
    initSecurityEnforcer();
}

console.log('[Security Enforcer] Content script loaded successfully');
