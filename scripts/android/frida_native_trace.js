/*
 * frida_native_trace.js - configurable Interceptor logger for native functions.
 *
 * Works with Frida 17.x (module-instance export lookup) and older Frida (static fallback).
 * Use on your own/CTF app (authorized lab targets only):
 *
 *   frida -U -f com.example.app -l scripts/android/frida_native_trace.js
 *
 * Target fields:
 *   module: 'libnative.so'   (or null for a global export such as libc open)
 *   symbol: 'verify'         (exported symbol; throws in Frida 17 if missing inside Interceptor setup)
 *   offset: 0x1234           (alternative to symbol: module.base + offset)
 *   args:   ['cstr', 'int']  types: cstr, wstr, ptr, int, uint, long, bytes:N, ignore
 *   ret:    'int'            types: int, uint, ptr, cstr, void, ignore
 *   forceIntReturn: 1        optional: replace integer return (e.g. force verify() to return 1)
 *
 * For unexported functions, get the file offset from Ghidra/Blutter/objdump and
 * use `{ module: 'libnative.so', offset: 0x4793c, args: ['cstr'], ret: 'int' }`.
 */

const CONFIG = {
  targets: [
    // Examples - replace with your target library/symbols:
    // { module: 'libc.so', symbol: 'strcmp', args: ['cstr', 'cstr'], ret: 'int' },
    // { module: 'libc.so', symbol: 'memcmp', args: ['bytes:32', 'bytes:32', 'int'], ret: 'int' },
    // { module: 'libnative.so', symbol: 'Java_com_example_ctf_Checker_verify', args: ['ptr', 'ptr', 'cstr'], ret: 'int' },
    // { module: 'libnative.so', symbol: 'check_flag', args: ['cstr'], ret: 'int' },
    // { module: 'libnative.so', offset: 0x1234, args: ['ptr', 'int'], ret: 'ptr' },
    // { module: null, symbol: 'open', args: ['cstr', 'int'], ret: 'int' },
  ],
  maxStringLength: 160,
  maxCalls: 200,
  dumpBacktrace: false,
};

const hooked = new Set();
let callCount = 0;

function findModule(name) {
  try { if (typeof Process.getModuleByName === 'function') return Process.getModuleByName(name); } catch (e) {}
  try { if (typeof Process.findModuleByName === 'function') return Process.findModuleByName(name); } catch (e) {}
  try {
    const mods = Process.enumerateModules();
    if (Array.isArray(mods)) {
      for (const m of mods) if (m.name === name) return m;
    }
  } catch (e) {}
  return null;
}

function findExportInModule(mod, symbol) {
  // Frida 17: instance methods. find* returns null, get* throws.
  try { if (typeof mod.findExportByName === 'function') return mod.findExportByName(symbol); } catch (e) {}
  try { if (typeof mod.getExportByName === 'function') { try { return mod.getExportByName(symbol); } catch (e) {} } } catch (e) {}
  // Older Frida: static Module API.
  try {
    if (typeof Module.findExportByName === 'function') return Module.findExportByName(mod.name, symbol);
  } catch (e) {}
  return null;
}

function findGlobalExport(symbol) {
  // Frida 17: global lookups are on Module (find* returns null, get* throws).
  try { if (typeof Module.findGlobalExportByName === 'function') return Module.findGlobalExportByName(symbol); } catch (e) {}
  try { if (typeof Module.getGlobalExportByName === 'function') { try { return Module.getGlobalExportByName(symbol); } catch (e) {} } } catch (e) {}
  // Frida 17.30+: ELF module-instance lookup is limited to a module's own symbols,
  // so global fallback checks common providers for libc.
  const libc = findModule('libc.so');
  if (libc) {
    const p = findExportInModule(libc, symbol);
    if (p) return p;
  }
  // Older Frida legacy global lookup.
  try {
    if (typeof Module.findExportByName === 'function') return Module.findExportByName(null, symbol);
  } catch (e) {}
  return null;
}

function readCString(ptr, maxLen) {
  try {
    if (!ptr || ptr.isNull()) return 'NULL';
    const s = ptr.readUtf8String(maxLen);
    return s === null ? 'NULL' : s;
  } catch (e) {
    return '<unreadable: ' + e + '>';
  }
}

function toHex(bytes, maxBytes) {
  if (bytes === null) return 'NULL';
  const u8 = new Uint8Array(bytes);
  const n = Math.min(u8.length, maxBytes);
  let out = '';
  for (let i = 0; i < n; i++) out += (u8[i] < 16 ? '0' : '') + u8[i].toString(16);
  if (u8.length > n) out += '...(' + u8.length + 'B)';
  return out;
}

function formatArg(typeSpec, ptr) {
  const spec = typeSpec || 'ptr';
  try {
    if (spec === 'ignore') return null;
    if (spec === 'cstr') return JSON.stringify(readCString(ptr, CONFIG.maxStringLength));
    if (spec === 'wstr') {
      if (ptr.isNull()) return 'NULL';
      const s = ptr.readUtf16String(CONFIG.maxStringLength);
      return JSON.stringify(s === null ? 'NULL' : s);
    }
    if (spec === 'int') return String(ptr.toInt32());
    if (spec === 'uint') return String(ptr.toUInt32());
    if (spec === 'long') return ptr.toInt64().toString();
    if (spec === 'ptr') return ptr.toString();
    if (spec.indexOf('bytes') === 0) {
      const parts = spec.split(':');
      const n = parts.length > 1 ? parseInt(parts[1], 10) : 32;
      if (ptr.isNull()) return 'NULL';
      return 'hex=' + toHex(ptr.readByteArray(n), n);
    }
    return ptr.toString();
  } catch (e) {
    return '<error: ' + e + '>';
  }
}

function formatRet(typeSpec, retval) {
  const spec = typeSpec || 'int';
  try {
    if (spec === 'ignore' || spec === 'void') return '';
    if (spec === 'int') return String(retval.toInt32());
    if (spec === 'uint') return String(retval.toUInt32());
    if (spec === 'ptr') return retval.toString();
    if (spec === 'cstr') return JSON.stringify(readCString(retval, CONFIG.maxStringLength));
    return retval.toString();
  } catch (e) {
    return '<error: ' + e + '>';
  }
}

function attachTarget(target, moduleObj) {
  const key = (target.module || '<global>') + '!' + (target.symbol !== undefined ? 'sym:' + target.symbol : 'off:' + target.offset);
  if (hooked.has(key)) return false;
  let addr = null;
  let display = '';
  if (target.offset !== undefined) {
    if (!moduleObj) return false;
    addr = moduleObj.base.add(target.offset);
    display = moduleObj.name + '!0x' + target.offset.toString(16);
  } else if (target.symbol !== undefined) {
    if (target.module) {
      if (!moduleObj) return false;
      addr = findExportInModule(moduleObj, target.symbol);
      display = target.module + '!' + target.symbol;
    } else {
      addr = findGlobalExport(target.symbol);
      display = target.symbol;
    }
  }
  if (!addr) {
    console.log('[!] could not resolve ' + (target.module || '<global>') + '!' + (target.symbol || '0x' + target.offset.toString(16)));
    return false;
  }
  hooked.add(key);
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        this._args = [];
        const specs = target.args || [];
        for (let i = 0; i < specs.length; i++) {
          const formatted = formatArg(specs[i], args[i]);
          if (formatted !== null) this._args.push(formatted);
        }
        this._count = ++callCount;
        if (CONFIG.maxCalls > 0 && this._count > CONFIG.maxCalls) {
          this._silent = true;
          return;
        }
        console.log('[enter] ' + display + '(' + this._args.join(', ') + ')');
        if (CONFIG.dumpBacktrace) {
          try { console.log(Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 8).map(DebugSymbol.fromAddress).join('\n')); } catch (e) {}
        }
      },
      onLeave(retval) {
        if (this._silent) return;
        const retText = formatRet(target.ret, retval);
        console.log('[leave] ' + display + ' -> ' + retText);
        if (target.forceIntReturn !== undefined) {
          retval.replace(ptr(target.forceIntReturn));
          console.log('[force] ' + display + ' retval replaced with ' + target.forceIntReturn);
        }
      },
    });
    console.log('[+] hooked ' + display + ' @ ' + addr);
    return true;
  } catch (e) {
    hooked.delete(key);
    console.log('[!] attach failed for ' + display + ': ' + e);
    return false;
  }
}

function hookConfiguredTargets() {
  for (const t of CONFIG.targets) {
    if (t.module) {
      const mod = findModule(t.module);
      if (mod) attachTarget(t, mod);
    } else {
      attachTarget(t, null);
    }
  }
}

if (!CONFIG.targets.length) {
  console.log('[!] CONFIG.targets is empty - add module/symbol or module/offset entries first');
} else {
  // Prefer the observer on Frida 17.28+: it fires for already-loaded modules
  // and for libraries loaded later, before the app uses them.
  if (typeof Process.attachModuleObserver === 'function') {
    Process.attachModuleObserver({
      onAdded(module) {
        for (const t of CONFIG.targets) {
          if (t.module && t.module === module.name) attachTarget(t, module);
        }
      },
    });
  }
  hookConfiguredTargets();
  if (hooked.size === 0) {
    console.log('[*] no targets resolved yet; hooks will attach when matching modules load (if observer is available)');
  }
}
