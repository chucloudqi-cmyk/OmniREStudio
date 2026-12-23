// OmniRE Studio official Ghidra headless export script (Apache-2.0 compatible).
// Usage (passed by analyzeHeadless -postScript):
//   ExportFunctions.java <output.json> <inventory|decompile>
// Emits a JSON document with function inventory and optional Ghidra decompiler output.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ExportFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "ghidra-export.json";
        boolean decompile = args.length > 1 && args[1].equalsIgnoreCase("decompile");
        DecompInterface ifc = new DecompInterface();
        if (decompile) {
            ifc.openProgram(currentProgram);
        }
        PrintWriter pw = new PrintWriter(new FileWriter(outPath));
        try {
            pw.println("{");
            pw.println("  \"schemaVersion\": 1,");
            pw.println("  \"program\": \"" + esc(currentProgram.getName()) + "\",");
            pw.println("  \"language\": \"" + esc(currentProgram.getLanguageID().toString()) + "\",");
            pw.println("  \"functions\": [");
            FunctionManager fm = currentProgram.getFunctionManager();
            FunctionIterator it = fm.getFunctions(true);
            int count = 0;
            while (it.hasNext()) {
                Function fn = it.next();
                if (count > 0) {
                    pw.println(",");
                }
                pw.print("    {\"entry\": \"" + esc(fn.getEntryPoint().toString()) + "\", \"name\": \"" + esc(fn.getName()) + "\", \"size\": " + fn.getBody().getNumAddresses());
                if (decompile) {
                    DecompileResults res = ifc.decompileFunction(fn, 60, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        pw.print(", \"decompiled\": \"" + esc(res.getDecompiledFunction().getC()) + "\"");
                    }
                }
                pw.print("}");
                count++;
            }
            pw.println("");
            pw.println("  ],");
            pw.println("  \"functionCount\": " + count + ",");
            pw.println("  \"mode\": \"" + (decompile ? "decompile" : "inventory") + "\"");
            pw.println("}");
        } finally {
            pw.close();
            if (decompile) {
                ifc.dispose();
            }
        }
        println("OmniRE Ghidra export: " + outPath);
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': b.append("\\\\"); break;
                case '"': b.append("\\\""); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.toString();
    }
}
