/*
 * frida_enum.js - enumerate interesting Java classes/methods and native exports.
 *
 * Use on your own/CTF app (authorized lab targets only):
 *   frida -U -f com.example.app -l scripts/android/frida_enum.js
 *   frida -U -n "App Name" -l scripts/android/frida_enum.js
 *
 * Frida 17 notes:
 *  - `frida -f` resumes automatically; `--no-pause` no longer exists (use --pause to hold).
 *  - If loading via Gadget script mode, bundle with frida-java-bridge first (see docs).
 */

const CONFIG = {
  classFilter: /example|ctf|flag|check|secret|native|crypto|license|auth/i,
  includeSystemClasses: false,
  maxClasses: 80,
  maxMembersPerClass: 30,
  nativeModuleFilter: /libnative|libcheck|libflag|libsecret|libapp\.so|libhermes|libil2cpp|libc\.so/i,
  nativeExportFilter: /flag|check|verify|secret|license|encrypt|decrypt|strcmp|strncmp|memcmp|JNI_OnLoad|Java_/i,
  maxNativeExports: 40,
};

function enumerateModules() {
  try {
    const res = Process.enumerateModules();
    if (Array.isArray(res)) return res;
  } catch (e) { /* legacy callback API */ }
  const res = [];
  try {
    Process.enumerateModules({ onMatch(m) { res.push(m); }, onComplete() {} });
  } catch (e) {}
  return res;
}

function enumerateExports(mod) {
  try {
    const res = mod.enumerateExports();
    if (Array.isArray(res)) return res;
  } catch (e) { /* legacy callback API */ }
  const res = [];
  try {
    mod.enumerateExports({ onMatch(e) { res.push(e); }, onComplete() {} });
  } catch (e) {}
  return res;
}

function javaListMembers(cls) {
  const out = [];
  const read = (fn) => {
    try {
      const arr = fn();
      for (let i = 0; i < arr.length; i++) {
        try { out.push(String(arr[i].toString())); } catch (e) {}
      }
    } catch (e) {}
  };
  read(() => cls.class.getDeclaredMethods());
  read(() => cls.class.getDeclaredConstructors());
  read(() => cls.class.getDeclaredFields());
  return Array.from(new Set(out));
}

function systemClass(name) {
  return /^(java\.|javax\.|android\.|androidx\.|kotlin\.|kotlinx\.|com\.android\.|com\.google\.android\.|dalvik\.|sun\.|org\.json\.)/.test(name);
}

function enumJava() {
  if (typeof Java === 'undefined') {
    console.log('[!] Java bridge not available in this runtime (Gadget script mode needs frida-java-bridge + frida-compile)');
    return;
  }
  Java.perform(() => {
    let classes = [];
    try { classes = Java.enumerateLoadedClassesSync(); } catch (e) { console.log('[!] enumerateLoadedClassesSync failed: ' + e); return; }
    const matched = [];
    for (const name of classes) {
      if (!CONFIG.includeSystemClasses && systemClass(name)) continue;
      if (!CONFIG.classFilter.test(name)) continue;
      matched.push(name);
    }
    matched.sort();
    console.log('[java] ' + matched.length + ' matching loaded class(es) (showing up to ' + CONFIG.maxClasses + ')');
    for (const name of matched.slice(0, CONFIG.maxClasses)) {
      let wrapper;
      try { wrapper = Java.use(name); } catch (e) { console.log('  ' + name + '  (use failed: ' + e + ')'); continue; }
      const members = javaListMembers(wrapper);
      console.log('  ' + name + '  [' + members.length + ' declared members]');
      for (const m of members.slice(0, CONFIG.maxMembersPerClass)) console.log('      ' + m);
      if (members.length > CONFIG.maxMembersPerClass) console.log('      ... ' + (members.length - CONFIG.maxMembersPerClass) + ' more');
    }
    if (!matched.length) {
      console.log('  no classes matched ' + CONFIG.classFilter + '; widen classFilter or set includeSystemClasses=true');
    }
  });
}

function enumNative() {
  const mods = enumerateModules().filter(m => CONFIG.nativeModuleFilter.test(m.name));
  console.log('[native] matching modules: ' + (mods.map(m => m.name + '@' + m.base).join(', ') || '(none loaded yet)'));
  for (const mod of mods) {
    const exports = enumerateExports(mod).filter(e => CONFIG.nativeExportFilter.test(e.name));
    console.log('  ' + mod.name + '  base=' + mod.base + '  size=0x' + mod.size.toString(16) + '  matching exports=' + exports.length);
    for (const exp of exports.slice(0, CONFIG.maxNativeExports)) console.log('      ' + exp.address + '  ' + exp.name);
    if (exports.length > CONFIG.maxNativeExports) console.log('      ... ' + (exports.length - CONFIG.maxNativeExports) + ' more');
  }
  // App-native libs are often loaded lazily after startup (System.loadLibrary in an Activity).
  // Attach an observer when available so new modules are reported without restarting.
  if (typeof Process.attachModuleObserver === 'function') {
    Process.attachModuleObserver({
      onAdded(module) {
        if (!CONFIG.nativeModuleFilter.test(module.name)) return;
        const exports = enumerateExports(module).filter(e => CONFIG.nativeExportFilter.test(e.name));
        console.log('[native:onAdded] ' + module.name + ' base=' + module.base + ' size=0x' + module.size.toString(16));
        for (const exp of exports.slice(0, CONFIG.maxNativeExports)) console.log('      ' + exp.address + '  ' + exp.name);
      },
    });
  } else {
    console.log('  note: Process.attachModuleObserver not available; libraries loaded later will not be listed');
  }
}

enumNative();
enumJava();
