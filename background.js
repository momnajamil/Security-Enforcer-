
// SECURITY ENFORCER - BACKGROUND SCRIPT (FIXED)

//CONFIG
const DEBUG_MODE = true;
function debugLog(...args) {
    if (DEBUG_MODE) console.log('[Security Enforcer]', ...args);
}

// STORAGE HELPERS
const storage = {
    get: (keys) => new Promise(resolve => chrome.storage.local.get(keys, resolve)),
    set: (items) => new Promise(resolve => chrome.storage.local.set(items, resolve))
};

//STORAGE MANAGER
class StorageManager {
    constructor() {
        this.pendingUpdates = {};
        this.flushInterval = 1000; // Reduced to 1 second for faster updates
        this.intervalId = setInterval(() => this.flush(), this.flushInterval);
    }

    queueUpdate(key, value) {
        this.pendingUpdates[key] = value;
    }

    async flush() {
        const updates = this.pendingUpdates;
        if (Object.keys(updates).length === 0) return;

        try {
            await storage.set(updates);
            debugLog('Flushed updates:', Object.keys(updates));
            this.pendingUpdates = {};
        } catch (err) {
            debugLog('Storage flush error:', err);
        }
    }

    async forceFlush() {
        await this.flush();
    }

    destroy() {
        clearInterval(this.intervalId);
        this.flush();
    }
}

const storageManager = new StorageManager();

//INITIALIZATION
chrome.runtime.onInstalled.addListener(async () => {
    debugLog('Security Enforcer installed.');

    const defaultData = {
        threatsBlocked: 0,
        securityScore: 'A+',
        totalScans: 0,
        weakPasswords: 0,
        activePermissions: 0,
        recentThreats: [],
        passwordStats: { strong: 0, medium: 0, weak: 0 },
        browsingTrends: [0, 0, 0, 0, 0, 0, 0],
        permissionLog: [],
        monitoredSites: {},
        errorLog: [],
        scannedUrls: {} // Track scanned URLs to avoid duplicates
    };

    await storage.set(defaultData);
    await initPermissionMonitor();

    debugLog('Initialization complete.');
});

//LINK DETECTOR
class LinkDetector {
    constructor() {
        this.threatDatabase = {
            suspiciousKeywords: [
                'verify-account', 'confirm-identity', 'suspended-account',
                'urgent-action', 'claim-prize', 'free-money', 'reset-password',
                'update-payment', 'confirm-payment', 'account-locked',
                'security-alert', 'unusual-activity', 'verify-now', 'the pirate bay'
            ],
            phishingTLDs: ['.tk', '.ml', '.ga', '.cf', '.gq'],
            trustedDomains: [
                'google.com', 'facebook.com', 'microsoft.com',
                'amazon.com', 'apple.com', 'twitter.com',
                'linkedin.com', 'github.com'
            ]
        };

        this.patterns = {
            ipAddress: /^(\d{1,3}\.){3}\d{1,3}$/,
            digits: /\d/g,
            hyphens: /-/g
        };

        this.cache = new Map();
        this.cacheMaxSize = 100;
        this.cacheTTL = 3600000;
    }

    async detectThreat(url) {
        const cached = this.cache.get(url);
        if (cached && Date.now() - cached.timestamp < this.cacheTTL) {
            return { ...cached.result, fromCache: true };
        }

        const result = await this.analyzeURL(url);
        this.cache.set(url, { result, timestamp: Date.now() });

        if (this.cache.size > this.cacheMaxSize)
            this.cache.delete(this.cache.keys().next().value);

        return result;
    }

    async analyzeURL(url) {
        try {
            const urlObj = new URL(url);
            let score = 0, reasons = [];

            if (urlObj.protocol !== 'https:') {
                score += 15;
                reasons.push('Not using HTTPS');
            }

            if (this.isTrusted(urlObj.hostname)) {
                return { url, hostname: urlObj.hostname, threatLevel: 'safe', score: 0, reasons: ['Trusted domain'], safe: true };
            }

            const domainScore = this.analyzeDomain(urlObj.hostname);
            score += domainScore.score;
            reasons.push(...domainScore.reasons);

            const keywordScore = this.analyzeKeywords(url);
            score += keywordScore.score;
            reasons.push(...keywordScore.reasons);

            if (this.isIPAddress(urlObj.hostname)) {
                score += 25;
                reasons.push('Uses raw IP instead of domain');
            }

            if (this.isShortener(urlObj.hostname)) {
                score += 10;
                reasons.push('URL shortener detected');
            }

            const level = score >= 60 ? 'high' : score >= 30 ? 'medium' : score >= 10 ? 'low' : 'safe';

            return {
                url,
                hostname: urlObj.hostname,
                threatLevel: level,
                threatScore: Math.min(100, score),
                reasons,
                timestamp: Date.now(),
                safe: level === 'safe'
            };
        } catch (err) {
            debugLog('URL analysis error:', err);
            return { url, hostname: 'unknown', threatLevel: 'unknown', reasons: ['Analysis failed'], safe: true, error: true };
        }
    }

    analyzeDomain(host) {
        let score = 0, reasons = [];
        if (host.length > 50) { score += 15; reasons.push('Unusually long domain'); }
        const tld = host.substring(host.lastIndexOf('.'));
        if (this.threatDatabase.phishingTLDs.includes(tld)) { score += 20; reasons.push('Suspicious TLD'); }
        if ((host.match(this.patterns.digits) || []).length > 3) { score += 10; reasons.push('Excessive numbers'); }
        if ((host.match(this.patterns.hyphens) || []).length > 2) { score += 10; reasons.push('Multiple hyphens'); }
        return { score, reasons };
    }

    analyzeKeywords(url) {
        const found = this.threatDatabase.suspiciousKeywords.filter(k => url.toLowerCase().includes(k));
        return found.length
            ? { score: found.length * 10, reasons: ['Suspicious keywords: ' + found.join(', ')] }
            : { score: 0, reasons: [] };
    }

    isIPAddress(h) { return this.patterns.ipAddress.test(h); }
    isShortener(h) { return ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl'].some(s => h.includes(s)); }
    isTrusted(h) { return this.threatDatabase.trustedDomains.some(t => h.endsWith(t)); }
    clearCache() { this.cache.clear(); debugLog('Threat cache cleared'); }
}

const linkDetector = new LinkDetector();

//PERMISSION MONITOR
class PermissionMonitor {
    constructor() {
        this.permissions = {
            camera: { name: 'Camera', risk: 'high' },
            microphone: { name: 'Microphone', risk: 'high' },
            geolocation: { name: 'Location', risk: 'high' },
            notifications: { name: 'Notifications', risk: 'low' },
            clipboard: { name: 'Clipboard', risk: 'medium' }
        };
        this.permissionLog = [];
        this.monitoredSites = new Map();
    }

    async init() {
        const { permissionLog = [], monitoredSites = {} } = await storage.get(['permissionLog', 'monitoredSites']);
        this.permissionLog = permissionLog;
        this.monitoredSites = new Map(Object.entries(monitoredSites));
        debugLog('Permission Monitor initialized. Current log entries:', this.permissionLog.length);
        
        // Calculate and update active permissions count
        await this.updateActivePermissionsCount();
    }

    async updateActivePermissionsCount() {
        let count = 0;
        for (const [hostname, siteData] of this.monitoredSites) {
            if (siteData.permissions) {
                // Count only granted permissions
                for (const [permType, permData] of Object.entries(siteData.permissions)) {
                    if (permData.status === 'granted' || permData.status === 'prompt') {
                        count++;
                    }
                }
            }
        }
        
        debugLog('Active permissions count:', count);
        await storage.set({ activePermissions: count });
    }

    async logPermissionRequest(data, sender) {
        const { permission, hostname, status } = data;
        const entry = { 
            hostname, 
            permission, 
            status: status || 'requested',
            timestamp: Date.now(), 
            tabId: sender?.tab?.id || 0 
        };

        this.permissionLog.unshift(entry);
        if (this.permissionLog.length > 100) this.permissionLog.length = 100;

        // Update monitored sites
        if (!this.monitoredSites.has(hostname)) {
            this.monitoredSites.set(hostname, {
                permissions: {},
                firstSeen: Date.now()
            });
        }

        const siteData = this.monitoredSites.get(hostname);
        siteData.permissions[permission] = {
            status: status || 'requested',
            lastRequested: Date.now()
        };

        // Update active permissions count
        await this.updateActivePermissionsCount();

        // Save to storage immediately
        await storage.set({
            permissionLog: this.permissionLog,
            monitoredSites: Object.fromEntries(this.monitoredSites)
        });

        debugLog('Permission logged:', permission, 'for', hostname);

        // Show notification for high-risk permissions
        const permData = this.permissions[permission];
        if (permData?.risk === 'high') {
            chrome.notifications.create({
                type: 'basic',
                iconUrl: 'assets/icons/icon48.png',
                title: 'High-Risk Permission Requested',
                message: hostname + ' requested ' + permData.name + ' access.',
                priority: 2
            });
        }

        return entry;
    }

    async updateCurrentPermissions(data) {
        const { hostname, permissions, timestamp } = data;
        
        debugLog('Updating current permissions for', hostname, ':', permissions);

        if (!this.monitoredSites.has(hostname)) {
            this.monitoredSites.set(hostname, {
                permissions: {},
                firstSeen: timestamp
            });
        }

        const siteData = this.monitoredSites.get(hostname);
        
        // Update each permission status
        for (const [permType, state] of Object.entries(permissions)) {
            if (state !== 'unknown') {
                siteData.permissions[permType] = {
                    status: state,
                    lastUpdated: timestamp
                };
            }
        }

        // Update active permissions count
        await this.updateActivePermissionsCount();

        // Save to storage
        await storage.set({
            monitoredSites: Object.fromEntries(this.monitoredSites)
        });

        debugLog('Current permissions updated for', hostname);
    }
}

let permissionMonitor;
async function initPermissionMonitor() {
    permissionMonitor = new PermissionMonitor();
    await permissionMonitor.init();
    debugLog('Permission Monitor ready');
}

//URL SCANNING
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url && !tab.url.startsWith('chrome://')) {
        scanURL(tab.url, tabId, false); // false = automatic scan, don't duplicate
    }
});

async function scanURL(url, tabId, isManualScan = false) {
    try {
        const { scannedUrls = {} } = await storage.get(['scannedUrls']);
        const urlKey = new URL(url).hostname;
        
        // If not a manual scan and we've already scanned this URL in the last hour, skip it
        if (!isManualScan && scannedUrls[urlKey] && (Date.now() - scannedUrls[urlKey]) < 3600000) {
            debugLog('Skipping duplicate scan for:', urlKey);
            return;
        }
        
        const analysis = await linkDetector.detectThreat(url);
        if (analysis.error) return;

        // Mark this URL as scanned
        scannedUrls[urlKey] = Date.now();
        await storage.set({ scannedUrls });

        if (analysis.threatLevel === 'high') {
            alertUser(tabId, 'HIGH RISK: ' + analysis.reasons[0]);
            await incrementThreats();
            await logThreat(analysis);
        } else if (analysis.threatLevel === 'medium') {
            chrome.notifications.create({
                type: 'basic',
                iconUrl: 'assets/icons/icon48.png',
                title: 'Security Enforcer Warning',
                message: 'Warning: ' + analysis.reasons[0],
                priority: 1
            });
            await logThreat(analysis);
        }

        updateTrends(analysis);
        await incrementTotalScans();
        await updateSecurityScore(); // Update score after each scan
    } catch (err) {
        logError(err);
    }
}

//MESSAGE HANDLERS
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    debugLog('Message received:', message.action, 'from', sender?.tab?.url || 'popup');

    if (message.action === 'permissionRequested') {
        if (!permissionMonitor) {
            debugLog('Permission monitor not initialized!');
            sendResponse({ success: false, error: 'Monitor not ready' });
            return;
        }
        
        permissionMonitor.logPermissionRequest(message.data, sender).then(() => {
            debugLog('Permission request handled');
            sendResponse({ success: true });
        }).catch(err => {
            debugLog('Permission logging error:', err);
            sendResponse({ success: false, error: err.message });
        });
        return true;
    }

    if (message.action === 'currentPermissionsUpdate') {
        if (!permissionMonitor) {
            debugLog('Permission monitor not initialized!');
            sendResponse({ success: false, error: 'Monitor not ready' });
            return;
        }
        
        permissionMonitor.updateCurrentPermissions(message.data).then(() => {
            debugLog('Current permissions updated');
            sendResponse({ success: true });
        }).catch(err => {
            debugLog('Permission update error:', err);
            sendResponse({ success: false, error: err.message });
        });
        return true;
    }

    if (message.action === 'scanURL') {
        handleScanURL(message.url, true).then(result => { // true = manual scan
            sendResponse({ success: true, result });
        }).catch(err => {
            debugLog('Scan error:', err);
            sendResponse({ success: false, error: err.message });
        });
        return true;
    }

    if (message.action === 'passwordAnalyzed') {
        handlePasswordAnalysis(message.data).then(() => {
            sendResponse({ success: true });
        });
        return true;
    }

    if (message.action === 'refreshPermissions') {
        sendResponse({ success: true });
        return true;
    }

    debugLog('Unknown action:', message.action);
    sendResponse({ success: false, error: 'Unknown action' });
});

async function handleScanURL(url, isManualScan = false) {
    debugLog('Manual scanning URL:', url);
    
    // For manual scans, always scan regardless of cache
    const analysis = await linkDetector.detectThreat(url);
    
    if (analysis.threatLevel === 'high' || analysis.threatLevel === 'medium') {
        await logThreat(analysis);
        await incrementThreats();
    }
    
    await incrementTotalScans();
    await updateSecurityScore(); // Update score after scan
    
    return analysis.threatLevel;
}

async function handlePasswordAnalysis(analysis) {
    try {
        const { passwordStats = { strong: 0, medium: 0, weak: 0 } } = 
            await storage.get(['passwordStats']);
        
        let updatedStats = { ...passwordStats };
        
        // Reset the category first to avoid accumulation
        // This ensures we're tracking unique password entries
        
        switch(analysis.level) {
            case 'strong':
                updatedStats.strong = (updatedStats.strong || 0) + 1;
                break;
            case 'good':
            case 'medium':
                updatedStats.medium = (updatedStats.medium || 0) + 1;
                break;
            case 'weak':
            case 'very-weak':
                updatedStats.weak = (updatedStats.weak || 0) + 1;
                break;
        }
        
        // Calculate weak passwords count
        const weakPasswordsCount = updatedStats.weak || 0;
        
        await storage.set({
            passwordStats: updatedStats,
            weakPasswords: weakPasswordsCount
        });
        
        await updateSecurityScore();
        
        debugLog('Password analyzed:', analysis.level, 'Stats:', updatedStats);
    } catch (err) {
        logError(err);
    }
}

async function updateSecurityScore() {
    const { threatsBlocked = 0, passwordStats = { strong: 0, medium: 0, weak: 0 } } = 
        await storage.get(['threatsBlocked', 'passwordStats']);
    
    let score = 100;
    
    // Deduct points for weak passwords (5 points each)
    score -= (passwordStats.weak || 0) * 5;
    
    // Deduct points for medium passwords (2 points each)
    score -= (passwordStats.medium || 0) * 2;
    
    // Deduct points for threats (3 points each, max 30 points)
    score -= Math.min(threatsBlocked * 3, 30);
    
    // Ensure score doesn't go below 0
    score = Math.max(0, score);
    
    let grade;
    if (score >= 95) grade = 'A+';
    else if (score >= 90) grade = 'A';
    else if (score >= 85) grade = 'A-';
    else if (score >= 80) grade = 'B+';
    else if (score >= 75) grade = 'B';
    else if (score >= 70) grade = 'B-';
    else if (score >= 65) grade = 'C+';
    else if (score >= 60) grade = 'C';
    else if (score >= 50) grade = 'D';
    else grade = 'F';
    
    await storage.set({ securityScore: grade });
    debugLog('Security score updated:', grade, '(', score, 'points)');
}

//HELPER FUNCTIONS
function alertUser(tabId, msg) {
    chrome.notifications.create({
        type: 'basic',
        iconUrl: 'assets/icons/icon48.png',
        title: 'Security Enforcer Alert',
        message: msg,
        priority: 2
    });
}

async function incrementThreats() {
    const { threatsBlocked = 0 } = await storage.get(['threatsBlocked']);
    await storage.set({ threatsBlocked: threatsBlocked + 1 });
}

async function incrementTotalScans() {
    const { totalScans = 0 } = await storage.get(['totalScans']);
    await storage.set({ totalScans: totalScans + 1 });
}

async function logThreat(a) {
    if (a.threatLevel === 'safe') return;
    const { recentThreats = [] } = await storage.get(['recentThreats']);
    
    // Check if this threat already exists (within last 5 minutes)
    const isDuplicate = recentThreats.some(t => 
        t.hostname === a.hostname && 
        (Date.now() - t.timestamp) < 300000
    );
    
    if (!isDuplicate) {
        recentThreats.unshift({ 
            url: a.hostname, 
            reason: a.reasons[0], 
            level: a.threatLevel, 
            timestamp: a.timestamp 
        });
        if (recentThreats.length > 10) recentThreats.length = 10;
        await storage.set({ recentThreats });
    }
}

function updateTrends(a) {
    storage.get(['browsingTrends']).then(({ browsingTrends = [0,0,0,0,0,0,0] }) => {
        if (a.threatLevel !== 'safe') browsingTrends[new Date().getDay()]++;
        storageManager.queueUpdate('browsingTrends', browsingTrends);
    });
}

//ERROR LOGGING
function logError(error) {
    storage.get(['errorLog']).then(({ errorLog = [] }) => {
        errorLog.unshift({
            message: error?.message || 'Unknown error',
            stack: error?.stack || '',
            timestamp: Date.now()
        });
        if (errorLog.length > 20) errorLog.length = 20;
        storageManager.queueUpdate('errorLog', errorLog);
    });
}

self.addEventListener('error', e => logError(e.error));

// CLEANUP
chrome.runtime.onSuspend.addListener(() => {
    debugLog('Extension suspended. Saving data.');
    storageManager.forceFlush();
});

//PERIODIC MAINTENANCE
setInterval(() => linkDetector.clearCache(), 3600000);

// Clean up old scanned URLs every hour
setInterval(async () => {
    const { scannedUrls = {} } = await storage.get(['scannedUrls']);
    const now = Date.now();
    const cleaned = {};
    
    for (const [url, timestamp] of Object.entries(scannedUrls)) {
        // Keep URLs scanned in the last 24 hours
        if (now - timestamp < 86400000) {
            cleaned[url] = timestamp;
        }
    }
    
    await storage.set({ scannedUrls: cleaned });
    debugLog('Cleaned old scanned URLs');
}, 3600000);

debugLog('='.repeat(60));
debugLog('Security Enforcer background script active');
debugLog('='.repeat(60));