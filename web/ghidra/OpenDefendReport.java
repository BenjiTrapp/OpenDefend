// Export read-only program metadata for an OpenDefend case.
//@category OpenDefend

import com.google.gson.Gson;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.nio.file.*;
import java.util.*;

public class OpenDefendReport extends GhidraScript {
    @Override public void run() throws Exception {
        if (currentProgram == null) throw new IllegalStateException("Open a program first");
        String hash = currentProgram.getExecutableSHA256();
        if (hash == null || !hash.matches("(?i)[a-f0-9]{64}"))
            throw new IllegalStateException("No executable SHA-256 recorded");
        Map<String,Object> report = new LinkedHashMap<>();
        report.put("sha256", hash.toLowerCase(Locale.ROOT));
        report.put("format", currentProgram.getExecutableFormat());
        report.put("language", currentProgram.getLanguageID().toString());
        report.put("functions", currentProgram.getFunctionManager().getFunctionCount());
        report.put("location", "Ghidra program database, image base " + currentProgram.getImageBase());
        List<String> imports = new ArrayList<>();
        SymbolIterator symbols = currentProgram.getSymbolTable().getExternalSymbols();
        while (symbols.hasNext() && imports.size() < 500) {
            monitor.checkCancelled();
            Symbol symbol = symbols.next();
            String name = symbol.getName(true);
            if (name.length() <= 160) imports.add(name);
        }
        report.put("imports", imports);
        // Existing database references only. No disassembly or analysis is triggered.
        List<Map<String,Object>> index = new ArrayList<>();
        var manager = currentProgram.getFunctionManager();
        var refs = currentProgram.getReferenceManager();
        var functions = manager.getFunctions(true);
        while (functions.hasNext() && index.size() < 500) {
            monitor.checkCancelled();
            Function function = functions.next();
            Map<String,Object> row = new LinkedHashMap<>();
            String name = function.getName();
            row.put("name", name.substring(0, Math.min(160, name.length())));
            row.put("entry", function.getEntryPoint().toString());
            row.put("bytes", function.getBody().getNumAddresses());
            List<String> sites = new ArrayList<>();
            var incoming = refs.getReferencesTo(function.getEntryPoint());
            int examined = 0;
            while (incoming.hasNext() && examined++ < 64 && sites.size() < 8) {
                Reference ref = incoming.next();
                if (ref.getReferenceType().isCall()) {
                    Function caller = manager.getFunctionContaining(ref.getFromAddress());
                    String site = ref.getFromAddress().toString();
                    sites.add(caller == null ? site : site + " in " + caller.getEntryPoint());
                }
            }
            row.put("callSites", sites);
            row.put("partial", incoming.hasNext());
            index.add(row);
        }
        report.put("functionIndex", index);
        report.put("indexPartial", functions.hasNext());
        report.put("observation", imports.size() + " external symbols listed");
        report.put("limitations", "Static metadata only. Up to 500 external symbols and 500 functions. Up to 8 incoming call sites from the first 64 references per entry. Imports do not prove execution.");
        Path output = isRunningHeadless() ? Path.of(getScriptArgs()[0]) :
            askFile("Save OpenDefend Ghidra JSON to a new file", "Save").toPath();
        Files.writeString(output, new Gson().toJson(report), StandardOpenOption.CREATE_NEW);
        println("OpenDefend report exported");
    }
}
