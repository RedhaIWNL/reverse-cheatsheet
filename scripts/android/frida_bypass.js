/*
 * frida_bypass.js - Java-layer root/debugger/TLS-pinning bypass helpers for authorized CTF/lab apps.
 *
 * Scope: use only on apps you own or have explicit authorization to test (CTF APKs, your lab).
 * This is NOT for intercepting third-party production traffic. Server-side attestation
 * (Play Integrity / SafetyNet) and native/Flutter pinning are not solved by local Java hooks.
 *
 * Usage (set CONFIG flags first):
 *   frida -U -f com.example.app -l scripts/android/frida_bypass.js
 *
 * Frida 17 notes:
 *  - `frida -f` resumes automatically; there is no --no-pause flag (use --pause to hold).
 *  - Gadget script mode: bundle this file with frida-java-bridge via frida-compile.
 *  - On Android 14+, the system CA store moved into the Conscrypt APEX; routing to mitmproxy
 *    may also need a CA install method for APEX (see android.md). Hooks here only bypass
 *    Java-layer trust/pinning checks.
 */

const CONFIG = {
  bypassRoot: true,
  bypassDebugger: true,
  bypassSslPinning: true,
  verbose: true,
};

function log(msg) { if (CONFIG.verbose) console.log(msg); }

function report(label, applied) { log((applied ? '[+] ' : '[-] ') + label); }

// Replace every overload of a method with a fixed return value (or no-op for void).
function replaceAll(className, methodName, returnValue, onlyReturnType) {
  let C;
  try { C = Java.use(className); } catch (e) { return 0; }
  let m;
  try { m = C[methodName]; } catch (e) { return 0; }
  if (!m) return 0;
  let overloads = [];
  try { overloads = m.overloads || []; } catch (e) {}
  if (!overloads.length) overloads = [m];
  let count = 0;
  for (const ov of overloads) {
    let ret = '';
    try { ret = ov.returnType; } catch (e) {}
    if (onlyReturnType && ret !== onlyReturnType) continue;
    try {
      if (typeof returnValue === 'function') {
        const builder = returnValue;
        ov.implementation = builder(ov);
      } else {
        ov.implementation = function () { return returnValue; };
      }
      count++;
    } catch (e) {
      log('[!] ' + className + '.' + methodName + ': ' + e);
    }
  }
  return count;
}

// --------------------------------------------------------------------------- root / file hiding
function installRootHooks() {
  let any = false;
  // Selective File.exists hiding for su/root/frida paths (based on MASTG/objection patterns).
  try {
    const File = Java.use('java.io.File');
    const exists = File.exists.overload();
    const suspicious = /(^|\/)(su|daemonsu|magisk(?:hide|d)?|busybox|frida[^/]*|xposed[^/]*|superuser)(\/|$)/i;
    exists.implementation = function () {
      let path = '';
      try { path = String(this.getAbsolutePath()); } catch (e) {}
      if (path && suspicious.test(path)) {
        log('[root] hiding File.exists("' + path + '") -> false');
        return false;
      }
      return exists.call(this);
    };
    any = true;
    report('File.exists selective root/frida path hiding', true);
  } catch (e) { report('File.exists hook: ' + e, false); }

  // RootBeer library checks (only if bundled in the target APK).
  const rootBeerMethods = [
    'isRooted', 'isRootedWithBusyBoxCheck', 'detectRootManagementApps',
    'detectPotentiallyDangerousApps', 'checkForBinary', 'checkForDangerousProps',
    'checkForMagiskBinary', 'checkSuExists', 'checkForRWPaths', 'detectTestKeys',
  ];
  let rb = 0;
  for (const method of rootBeerMethods) rb += replaceAll('com.scottyab.rootbeer.RootBeer', method, false);
  if (rb > 0) { any = true; report('RootBeer methods hooked (' + rb + ')', true); }

  // App-specific root checks: find them in jadx/frida_enum.js and add hooks here, e.g.:
  // replaceAll('com.example.ctf.RootChecker', 'isRooted', false);
  if (!any) log('[-] no root hooks applied (custom checks may need app-specific hooks)');
  return any;
}

function installDebuggerHooks() {
  let n = 0;
  n += replaceAll('android.os.Debug', 'isDebuggerConnected', false);
  n += replaceAll('android.os.Debug', 'waitingForDebugger', false);
  report('Android Debug Java hooks (' + n + ')', n > 0);
  return n > 0;
}

// --------------------------------------------------------------------------- TLS pinning (Java layer)
let permissiveTrustManager = null;

function getPermissiveTrustManager() {
  if (permissiveTrustManager) return permissiveTrustManager;
  const X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
  const PermissiveTrustManager = Java.registerClass({
    name: 're.ctf.PermissiveTrustManager',
    implements: [X509TrustManager],
    methods: {
      checkClientTrusted(chain, authType) {},
      checkServerTrusted(chain, authType) {},
      getAcceptedIssuers() { return Java.array('java.security.cert.X509Certificate', []); },
    },
  });
  permissiveTrustManager = PermissiveTrustManager.$new();
  return permissiveTrustManager;
}

function installSslHooks() {
  let any = false;

  // 1) Replace TrustManager[] passed to SSLContext.init(...) with a permissive manager.
  try {
    const SSLContext = Java.use('javax.net.ssl.SSLContext');
    const init = SSLContext.init;
    let hooked = 0;
    for (const ov of (init.overloads || [])) {
      const types = ov.argumentTypes || [];
      const tmIndex = types.findIndex(t => t.indexOf('TrustManager') !== -1);
      if (tmIndex === -1) continue;
      ov.implementation = function () {
        const args = Array.prototype.slice.call(arguments);
        try {
          args[tmIndex] = Java.array('javax.net.ssl.TrustManager', [getPermissiveTrustManager()]);
        } catch (e) {
          log('[ssl] SSLContext.init arg replace failed: ' + e);
        }
        return ov.call(this, ...args);
      };
      hooked++;
    }
    if (hooked) { any = true; report('SSLContext.init TrustManager replacement (' + hooked + ' overloads)', true); }
  } catch (e) { report('SSLContext.init hook: ' + e, false); }

  // 2) Android Conscrypt TrustManagerImpl checks -> return empty ArrayList (success path).
  const ArrayList = Java.use('java.util.ArrayList');
  for (const method of ['verifyChain', 'checkTrustedRecursive', 'checkTrusted']) {
    try {
      const TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      const m = TMI[method];
      let hooked = 0;
      for (const ov of (m.overloads || [])) {
        let ret = '';
        try { ret = ov.returnType; } catch (e) {}
        if (ret !== 'java.util.List' && ret !== 'java.util.Collection') continue;
        ov.implementation = function () { return ArrayList.$new(); };
        hooked++;
      }
      if (hooked) { any = true; report('Conscrypt TrustManagerImpl.' + method + ' (' + hooked + ')', true); }
    } catch (e) { /* class/method not present on this Android version */ }
  }

  // 3) OkHttp CertificatePinner checks -> no-op (void overloads).
  for (const method of ['check', 'check$okhttp']) {
    const n = replaceAll('okhttp3.CertificatePinner', method, function () { return undefined; }, 'void');
    if (n > 0) { any = true; report('OkHttp CertificatePinner.' + method + ' (' + n + ')', true); }
  }

  // 4) OkHttp hostname verifier -> true (boolean overloads).
  for (const cls of ['okhttp3.internal.tls.OkHostnameVerifier', 'com.android.org.conscrypt.OkHostnameVerifier']) {
    const n = replaceAll(cls, 'verify', true, 'boolean');
    if (n > 0) { any = true; report(cls + '.verify (' + n + ')', true); }
  }

  // 5) Legacy custom X509TrustManager implementations are covered by (1) when they go through
  //    SSLContext.init. If the app calls checkServerTrusted directly, hook its class specifically:
  // replaceAll('com.example.ctf.PinnedTrustManager', 'checkServerTrusted', function () { return undefined; }, 'void');

  if (!any) log('[-] no TLS hooks applied; pinning may be native/Flutter or use a custom class (see android.md)');
  return any;
}

if (typeof Java === 'undefined') {
  console.log('[!] Java bridge not available (Gadget script mode needs frida-java-bridge + frida-compile)');
} else {
  Java.perform(() => {
    if (CONFIG.bypassRoot) installRootHooks();
    if (CONFIG.bypassDebugger) installDebuggerHooks();
    if (CONFIG.bypassSslPinning) installSslHooks();
    console.log('[*] hooks installed; if a check runs before this script loaded, use spawn mode (-f) and hook early');
  });
}
