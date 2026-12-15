/*
 * frida_java_trace.js - log arguments and return values of selected Java methods.
 *
 * Edit CONFIG.targets, then run:
 *   frida -U -f com.example.app -l scripts/android/frida_java_trace.js
 *   frida -U -n "App Name" -l scripts/android/frida_java_trace.js
 *
 * Target entries:
 *   { className: 'com.example.ctf.Checker', method: 'check' }             // all overloads
 *   { className: 'com.example.ctf.Checker', method: 'check',
 *     overload: 'java.lang.String, int' }                                // only matching argument types
 *   { className: 'com.example.ctf.Secret', method: '$init' }              // constructor
 *   { className: 'com.example.ctf.Checker', method: 'check', logStack: true }
 *
 * Frida 17: `frida -f` resumes automatically (no --no-pause). Gadget script mode
 * needs this file bundled with frida-java-bridge (see android.md).
 */

const CONFIG = {
  targets: [
    // Examples - replace with classes/methods found by jadx or frida_enum.js:
    // { className: 'com.example.ctf.MainActivity', method: 'onCreate' },
    // { className: 'com.example.ctf.Checker', method: 'check' },
    // { className: 'com.example.ctf.Checker', method: 'check', overload: 'java.lang.String' },
    // { className: 'com.example.ctf.NativeBridge', method: 'verify' },
  ],
  maxStringLength: 200,
  maxArrayLength: 64,
  deoptimizeEverything: false,
  logStacks: false,
};

function useClass(name) {
  try {
    return Java.use(name);
  } catch (firstError) {
    // Packed/plugin apps may load classes in a non-default class loader.
    try {
      const loaders = Java.enumerateClassLoadersSync();
      for (const loader of loaders) {
        try {
          const factory = Java.ClassFactory.get(loader);
          return factory.use(name);
        } catch (e) {}
      }
    } catch (e) {}
    throw firstError;
  }
}

function bytesToHex(bytes, max) {
  const n = Math.min(bytes.length, max);
  const parts = [];
  for (let i = 0; i < n; i++) {
    const b = bytes[i] & 0xff;
    parts.push((b < 16 ? '0' : '') + b.toString(16));
  }
  return parts.join('') + (bytes.length > max ? '...(' + bytes.length + ' bytes)' : '');
}

function bytesToAscii(bytes, max) {
  const n = Math.min(bytes.length, max);
  let s = '';
  for (let i = 0; i < n; i++) {
    const b = bytes[i] & 0xff;
    s += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
  }
  return s + (bytes.length > max ? '...' : '');
}

function fmt(v, depth) {
  depth = depth || 0;
  try {
    if (v === null || v === undefined) return String(v);
    const t = typeof v;
    if (t === 'string') return JSON.stringify(v.length > CONFIG.maxStringLength ? v.slice(0, CONFIG.maxStringLength) + '...(' + v.length + ')' : v);
    if (t === 'number' || t === 'boolean' || t === 'bigint') return String(v);
    // Java byte[] wrapper: has length + numeric-ish indexed access; use className if available.
    let cls = '';
    try { cls = String(v.$className || ''); } catch (e) {}
    if (cls === '[B') {
      const len = v.length;
      const arr = [];
      for (let i = 0; i < Math.min(len, CONFIG.maxArrayLength); i++) arr.push(v[i] & 0xff);
      return 'byte[' + len + ']{hex=' + bytesToHex(arr, CONFIG.maxArrayLength) + ', ascii=' + JSON.stringify(bytesToAscii(arr, CONFIG.maxArrayLength)) + '}';
    }
    if (typeof v.length === 'number' && cls.startsWith('[')) {
      const arr = [];
      for (let i = 0; i < Math.min(v.length, CONFIG.maxArrayLength); i++) arr.push(depth > 0 ? '...' : fmt(v[i], depth + 1));
      return cls + '(' + v.length + ')[' + arr.join(', ') + (v.length > CONFIG.maxArrayLength ? ', ...' : '') + ']';
    }
    let s = String(v.toString());
    if (cls === 'java.lang.String') s = JSON.stringify(s);
    if (s.length > CONFIG.maxStringLength) s = s.slice(0, CONFIG.maxStringLength) + '...';
    return s;
  } catch (e) {
    return '<unprintable ' + e + '>';
  }
}

function hookTarget(target) {
  let Cls;
  try {
    Cls = useClass(target.className);
  } catch (e) {
    console.log('[!] class not found: ' + target.className + ' (' + e + ')');
    return;
  }
  let method;
  try {
    method = Cls[target.method];
  } catch (e) {
    method = null;
  }
  if (!method) {
    console.log('[!] method not found: ' + target.className + '.' + target.method + ' (constructors are $init)');
    return;
  }
  let overloads = [];
  try { overloads = method.overloads || []; } catch (e) {}
  if (!overloads.length) overloads = [method];
  let hooked = 0;
  for (const ov of overloads) {
    let sig = '';
    try { sig = ov.argumentTypes.join(', ') + ' -> ' + ov.returnType; } catch (e) { sig = '?'; }
    if (target.overload && sig.indexOf(target.overload) === -1) continue;
    const tag = target.className + '.' + target.method + '(' + sig + ')';
    try {
      ov.implementation = function () {
        const args = Array.prototype.slice.call(arguments);
        const argText = args.map(a => fmt(a, 0)).join(', ');
        console.log('[enter] ' + tag + '  args=[' + argText + ']');
        if (target.logStack || CONFIG.logStacks) {
          try { console.log(Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Exception').$new())); } catch (e) {}
        }
        let ret;
        try {
          ret = ov.call(this, ...args);
        } catch (err) {
          console.log('[throw] ' + tag + '  error=' + err);
          throw err;
        }
        if (target.method !== '$init') {
          console.log('[leave] ' + tag + '  ret=' + fmt(ret, 0));
        }
        return ret;
      };
      hooked++;
      console.log('[+] hooked ' + tag);
    } catch (e) {
      console.log('[!] failed to hook ' + tag + ': ' + e);
    }
  }
  if (!hooked) console.log('[!] no overloads hooked for ' + target.className + '.' + target.method + (target.overload ? ' matching "' + target.overload + '"' : ''));
}

if (typeof Java === 'undefined') {
  console.log('[!] Java bridge not available (Gadget script mode needs frida-java-bridge + frida-compile)');
} else {
  Java.perform(() => {
    if (CONFIG.deoptimizeEverything) {
      try { Java.deoptimizeEverything(); console.log('[*] Java.deoptimizeEverything() enabled (interpreter mode; slower)'); } catch (e) {}
    }
    if (!CONFIG.targets.length) {
      console.log('[!] CONFIG.targets is empty - add className/method entries before running');
    }
    for (const t of CONFIG.targets) hookTarget(t);
  });
}
