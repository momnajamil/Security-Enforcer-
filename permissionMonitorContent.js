// SECURITY ENFORCER - PERMISSION MONITOR CONTENT SCRIPT
// Detects permission requests AND checks current permissions

(() => {
    'use strict';
    console.log('[Security Enforcer] Permission Monitor Content Script Loaded');

    const hostname = window.location.hostname || 'unknown-host';
    const currentPermissions = {
        camera: 'unknown',
        microphone: 'unknown',
        geolocation: 'unknown',
        notifications: 'unknown',
        clipboard: 'unknown'
    };

    
    // HELPER FUNCTIONS
    

    // Send message to background script with error handling
    function safeSendMessage(message, callback) {
        try {
            chrome.runtime.sendMessage(message, callback);
        } catch (err) {
            // Ignore "Extension context invalidated" errors (happens when extension reloads)
            if (!err.message?.includes('Extension context invalidated')) {
                console.error('[Security Enforcer] Message error:', err);
            }
        }
    }

    // Send permission request to background
    function reportPermission(permissionType, action = 'requested') {
        safeSendMessage({
            action: 'permissionRequested',
            data: {
                permission: permissionType,
                hostname,
                timestamp: Date.now(),
                status: action
            }
        });
        console.log(`[Security Enforcer] Reported ${permissionType} permission: ${action}`);
    }

    // Send current permission status to background
    function reportCurrentPermissions(permissions) {
        safeSendMessage({
            action: 'currentPermissionsUpdate',
            data: {
                hostname,
                permissions,
                timestamp: Date.now()
            }
        });
        console.log('[Security Enforcer] Current permissions reported:', permissions);
    }

   
    // CHECK CURRENT PERMISSIONS
    

    async function checkAllPermissions() {
        console.log('[Security Enforcer] Checking current permissions...');

        // Check Camera
        try {
            const cameraResult = await navigator.permissions.query({ name: 'camera' });
            currentPermissions.camera = cameraResult.state;
            console.log('[Security Enforcer] Camera permission:', cameraResult.state);
            
            // Listen for permission changes
            cameraResult.addEventListener('change', () => {
                currentPermissions.camera = cameraResult.state;
                console.log('[Security Enforcer] Camera permission changed to:', cameraResult.state);
                reportCurrentPermissions(currentPermissions);
            });
        } catch (err) {
            console.log('[Security Enforcer] Camera permission check not supported');
        }

        // Check Microphone
        try {
            const micResult = await navigator.permissions.query({ name: 'microphone' });
            currentPermissions.microphone = micResult.state;
            console.log('[Security Enforcer] Microphone permission:', micResult.state);
            
            micResult.addEventListener('change', () => {
                currentPermissions.microphone = micResult.state;
                console.log('[Security Enforcer] Microphone permission changed to:', micResult.state);
                reportCurrentPermissions(currentPermissions);
            });
        } catch (err) {
            console.log('[Security Enforcer] Microphone permission check not supported');
        }

        // Check Geolocation
        try {
            const geoResult = await navigator.permissions.query({ name: 'geolocation' });
            currentPermissions.geolocation = geoResult.state;
            console.log('[Security Enforcer] Geolocation permission:', geoResult.state);
            
            geoResult.addEventListener('change', () => {
                currentPermissions.geolocation = geoResult.state;
                console.log('[Security Enforcer] Geolocation permission changed to:', geoResult.state);
                reportCurrentPermissions(currentPermissions);
            });
        } catch (err) {
            console.log('[Security Enforcer] Geolocation permission check not supported');
        }

        // Check Notifications
        try {
            if (window.Notification) {
                currentPermissions.notifications = Notification.permission;
                console.log('[Security Enforcer] Notifications permission:', Notification.permission);
            }
        } catch (err) {
            console.log('[Security Enforcer] Notifications permission check not supported');
        }

        // Check Clipboard (read permission)
        try {
            const clipboardResult = await navigator.permissions.query({ name: 'clipboard-read' });
            currentPermissions.clipboard = clipboardResult.state;
            console.log('[Security Enforcer] Clipboard permission:', clipboardResult.state);
            
            clipboardResult.addEventListener('change', () => {
                currentPermissions.clipboard = clipboardResult.state;
                console.log('[Security Enforcer] Clipboard permission changed to:', clipboardResult.state);
                reportCurrentPermissions(currentPermissions);
            });
        } catch (err) {
            console.log('[Security Enforcer] Clipboard permission check not supported');
        }

        // Report initial permissions
        reportCurrentPermissions(currentPermissions);
        
        return currentPermissions;
    }

    
    // INTERCEPT PERMISSION REQUESTS
   
    // CAMERA & MICROPHONE DETECTION
    try {
        if (navigator.mediaDevices?.getUserMedia) {
            const originalGetUserMedia = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
            navigator.mediaDevices.getUserMedia = async function(constraints) {
                console.log('[Security Enforcer] Media access requested:', constraints);

                if (constraints?.video) {
                    reportPermission('camera', 'requested');
                    console.log('[Security Enforcer] 📹 Camera access requested');
                }
                if (constraints?.audio) {
                    reportPermission('microphone', 'requested');
                    console.log('[Security Enforcer] 🎤 Microphone access requested');
                }

                try {
                    const result = await originalGetUserMedia(constraints);
                    // Permission was granted - the change listener will catch this
                    return result;
                } catch (err) {
                    console.log('[Security Enforcer] Media access denied by user');
                    throw err;
                }
            };
        }
    } catch (err) {
        console.error('[Security Enforcer] Error in media permission monitoring:', err);
    }

    // GEOLOCATION DETECTION
    try {
        if (navigator.geolocation) {
            const origGetPos = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation);
            const origWatchPos = navigator.geolocation.watchPosition.bind(navigator.geolocation);

            navigator.geolocation.getCurrentPosition = function(success, error, options) {
                console.log('[Security Enforcer] 📍 Geolocation requested');
                reportPermission('geolocation', 'requested');
                
                return origGetPos(success, error, options);
            };

            navigator.geolocation.watchPosition = function(success, error, options) {
                console.log('[Security Enforcer] 📍 Geolocation watch requested');
                reportPermission('geolocation', 'requested');
                
                return origWatchPos(success, error, options);
            };
        }
    } catch (err) {
        console.error('[Security Enforcer] Error in geolocation monitoring:', err);
    }

    // NOTIFICATION DETECTION
    try {
        if (window.Notification?.requestPermission) {
            const origRequestPermission = Notification.requestPermission.bind(Notification);
            Notification.requestPermission = async function(...args) {
                console.log('[Security Enforcer] 🔔 Notification permission requested');
                reportPermission('notifications', 'requested');
                
                try {
                    const result = await origRequestPermission(...args);
                    currentPermissions.notifications = result;
                    return result;
                } catch (err) {
                    throw err;
                }
            };
        }
    } catch (err) {
        console.error('[Security Enforcer] Error in notification monitoring:', err);
    }

    // CLIPBOARD DETECTION
    try {
        if (navigator.clipboard?.readText) {
            const origReadText = navigator.clipboard.readText.bind(navigator.clipboard);
            navigator.clipboard.readText = async function(...args) {
                console.log('[Security Enforcer] 📋 Clipboard read requested');
                reportPermission('clipboard', 'requested');
                
                try {
                    const result = await origReadText(...args);
                    return result;
                } catch (err) {
                    throw err;
                }
            };
        }

        if (navigator.clipboard?.read) {
            const origRead = navigator.clipboard.read.bind(navigator.clipboard);
            navigator.clipboard.read = async function(...args) {
                console.log('[Security Enforcer] 📋 Clipboard read requested');
                reportPermission('clipboard', 'requested');
                
                try {
                    const result = await origRead(...args);
                    return result;
                } catch (err) {
                    throw err;
                }
            };
        }
    } catch (err) {
        console.error('[Security Enforcer] Error in clipboard monitoring:', err);
    }

    
    // LISTEN FOR MESSAGES FROM BACKGROUND
   
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
        if (message.action === 'getPagePermissions') {
            checkAllPermissions().then(permissions => {
                sendResponse({ success: true, permissions });
            });
            return true;
        }
    });

    
    // INITIALIZE - Check permissions on page load
    // Wait for page to fully load before checking permissions
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => {
            setTimeout(checkAllPermissions, 1000);
        });
    } else {
        setTimeout(checkAllPermissions, 1000);
    }

    // Also check when page becomes visible (user switches tabs)
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') {
            checkAllPermissions();
        }
    });

    console.log('[Security Enforcer] Permission monitor initialized successfully');
    console.log('[Security Enforcer] Monitoring site:', hostname);
})();
