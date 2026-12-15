# Headless-friendly Ghidra script (Jython 2.7 / PyGhidra compatible subset).
# Exports decompiled C, function list, and defined strings.
#
# Usage via analyzeHeadless:
#   -scriptPath automation/ghidra_scripts -postScript ExportRevArtifacts.py <output_dir>
#
# Writes into <output_dir>:
#   decompiled.c   pseudo-C for every non-thunk, non-external function
#   functions.txt  entry address <TAB> body size <TAB> function name
#   strings.txt    address <TAB> string
#
# @category RevAutomation

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
import io
import os
import sys
import traceback


def _text(value):
    if isinstance(value, unicode):
        return value
    try:
        return unicode(value)
    except Exception:
        return str(value)


def _esc(value):
    return value.replace(u"\r", u"\\r").replace(u"\n", u"\\n").replace(u"\t", u"\\t")


def run():
    if currentProgram is None:
        print("ERROR: no current program")
        return
    args = getScriptArgs()
    if len(args) < 1:
        print("ERROR: usage: ExportRevArtifacts.py <output_dir>")
        return
    out_dir = _text(args[0])
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir)

    decompiled_path = os.path.join(out_dir, "decompiled.c")
    functions_path = os.path.join(out_dir, "functions.txt")
    strings_path = os.path.join(out_dir, "strings.txt")
    monitor = ConsoleTaskMonitor()

    decompiler = DecompInterface()
    decompiler.openProgram(currentProgram)

    func_count = 0
    decompiled_count = 0
    decompiled_w = io.open(decompiled_path, "w", encoding="utf-8")
    functions_w = io.open(functions_path, "w", encoding="utf-8")
    try:
        functions_w.write(u"# entry\tbody_size\tname\n")
        decompiled_w.write(u"// Decompiled by ExportRevArtifacts.py\n")
        decompiled_w.write(u"// Program: %s  Language: %s\n\n" % (_text(currentProgram.getName()), _text(currentProgram.getLanguageID())))
        functions = currentProgram.getFunctionManager().getFunctions(True)
        while functions.hasNext() and not monitor.isCancelled():
            fn = functions.next()
            if fn.isExternal() or fn.isThunk():
                continue
            func_count += 1
            functions_w.write(u"%s\t%d\t%s\n" % (_text(fn.getEntryPoint()), fn.getBody().getNumAddresses(), _text(fn.getName())))
            decompiled_w.write(u"// ============================================================\n")
            decompiled_w.write(u"// %s @ %s\n" % (_text(fn.getName()), _text(fn.getEntryPoint())))
            decompiled_w.write(u"// ============================================================\n")
            try:
                result = decompiler.decompileFunction(fn, 60, monitor)
                if result is not None and result.decompileCompleted() and result.getDecompiledFunction() is not None:
                    decompiled_w.write(_text(result.getDecompiledFunction().getC()))
                    decompiled_count += 1
                else:
                    msg = "unknown error"
                    try:
                        if result is not None and result.getErrorMessage() is not None:
                            msg = _text(result.getErrorMessage())
                    except Exception:
                        pass
                    decompiled_w.write(u"// decompilation failed: %s\n" % msg)
            except Exception as exc:
                decompiled_w.write(u"// decompilation raised: %s\n" % _text(exc))
            decompiled_w.write(u"\n")
            if (func_count % 25) == 0:
                print("decompiled %d/%d functions..." % (decompiled_count, func_count))
    finally:
        decompiled_w.close()
        functions_w.close()

    string_count = 0
    strings_w = io.open(strings_path, "w", encoding="utf-8")
    try:
        strings_w.write(u"# address\tstring\n")
        data_it = currentProgram.getListing().getDefinedData(True)
        while data_it.hasNext() and not monitor.isCancelled():
            d = data_it.next()
            try:
                value = d.getValue()
            except Exception:
                value = None
            if value is None:
                continue
            type_name = ""
            try:
                type_name = _text(value.getClass().getName())
            except Exception:
                pass
            if isinstance(value, basestring) or type_name in ("java.lang.String", "java.lang.CharSequence"):
                strings_w.write(u"%s\t%s\n" % (_text(d.getAddress()), _esc(_text(value))))
                string_count += 1
    finally:
        strings_w.close()

    try:
        decompiler.dispose()
    except Exception:
        pass
    print("ExportRevArtifacts: functions=%d decompiled=%d strings=%d out=%s" % (func_count, decompiled_count, string_count, out_dir))


try:
    run()
except Exception:
    print("ERROR: ExportRevArtifacts failed")
    traceback.print_exc()
