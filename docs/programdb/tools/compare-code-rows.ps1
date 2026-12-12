param(
    [Parameter(Mandatory = $true)][string]$Off,
    [Parameter(Mandatory = $true)][string]$On,
    [string]$Label = '',
    [ValidateSet('Native', 'Fallback', 'Java')][string]$Expect = 'Native',
    # Pinned baseline row counts (2026-12-12 review). OFF==ON equality alone is
    # not a baseline: both legs could shrink together. When the caller passes
    # -ExpectRows, the OFF leg's total row lines must equal it exactly.
    # DA121 measured baselines: WinHelloCPP 69084 lines / 16140 records
    # (java-built); see decision log DA121. Pass 0 (default) to disable.
    [long]$ExpectRows = 0
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Off)) { throw "missing OFF snapshot: $Off" }
if (-not (Test-Path -LiteralPath $On)) { throw "missing ON snapshot: $On" }
if (-not $Label) { $Label = [IO.Path]::GetFileName($Off) }

$source = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public static class CodeRowGate
{
    public static string OffCounters;
    public static string OnCounters;

    private sealed class Section
    {
        public string Table;
        public List<string> Columns = new List<string>();
        public string KeyName = "key";
    }

    private static bool IsLegend(string line)
    {
        return line.StartsWith("PROGRAM ") || line.StartsWith("FILE ") ||
               line.StartsWith("COUNTERS ");
    }

    private static string LegendKind(string line)
    {
        int i = line.IndexOf(' ');
        return i < 0 ? line : line.Substring(0, i);
    }

    private static void Bump(Dictionary<string, long> map, string key)
    {
        long n;
        map.TryGetValue(key, out n);
        map[key] = n + 1;
    }

    // "TABLE COLUMNS <table> key=<KeyName> Proto ID:Int Flags:Byte ..."
    // Field names may contain spaces, so a column ends at the token carrying
    // the ':' type suffix. This is the same wire text CodeRowSnapshot writes.
    private static Section ParseColumns(string line)
    {
        Section s = new Section();
        string rest = line.Substring("TABLE COLUMNS ".Length);
        int sp = rest.IndexOf(' ');
        s.Table = sp < 0 ? rest : rest.Substring(0, sp);
        rest = sp < 0 ? "" : rest.Substring(sp + 1);
        string[] tokens = rest.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        string pending = null;
        foreach (string token in tokens)
        {
            if (token.StartsWith("key="))
            {
                s.KeyName = token.Substring(4);
                continue;
            }
            if (pending == null) pending = token;
            else pending = pending + " " + token;
            int colon = pending.IndexOf(':');
            if (colon > 0)
            {
                s.Columns.Add(pending.Substring(0, colon));
                pending = null;
            }
        }
        return s;
    }

    private static string LocateRow(string line)
    {
        if (!line.StartsWith("ROW ")) return null;
        int first = line.IndexOf(' ', 4);
        if (first < 0) return "table=? key=?";
        int second = line.IndexOf(' ', first + 1);
        string table = line.Substring(4, first - 4);
        string key = second < 0 ? line.Substring(first + 1)
                                : line.Substring(first + 1, second - first - 1);
        return "table=" + table + " key=" + key;
    }

    private static string ColumnAt(string line, Section section, int offset)
    {
        if (section != null && section.Columns.Count > 0)
        {
            string best = "<before-first-column>";
            int bestPos = -1;
            foreach (string name in section.Columns)
            {
                int p = line.IndexOf(" " + name + "=", StringComparison.Ordinal);
                if (p >= 0 && p <= offset && p > bestPos)
                {
                    bestPos = p;
                    best = name;
                }
            }
            return best;
        }
        return "<unknown-column>";
    }

    private static string Truncate(string s)
    {
        if (s == null) return "<null>";
        return s.Length <= 400 ? s : s.Substring(0, 400) + "...";
    }

    public static bool Compare(string offPath, string onPath, string label)
    {
        Dictionary<string, long> offCounts = new Dictionary<string, long>();
        Dictionary<string, long> onCounts = new Dictionary<string, long>();
        Dictionary<string, long> offRows = new Dictionary<string, long>();
        Dictionary<string, long> onRows = new Dictionary<string, long>();
        Dictionary<string, Section> sections = new Dictionary<string, Section>();
        string sectionName = "preamble";
        Section section = null;
        long offLines = 0, onLines = 0, offRowsTotal = 0, onRowsTotal = 0;
        long firstDiff = -1;
        string offLine = null, onLine = null, diffSection = null, diffLocation = null;
        string diffColumn = null;
        long diffColumnOffset = -1;
        string offCounters = null, onCounters = null;

        using (StreamReader a = new StreamReader(offPath, Encoding.UTF8))
        using (StreamReader b = new StreamReader(onPath, Encoding.UTF8))
        {
            while (true)
            {
                string x = a.ReadLine();
                string y = b.ReadLine();
                if (x == null && y == null) break;
                offLines++; onLines++;
                if (x == null || y == null)
                {
                    if (firstDiff < 0)
                    {
                        firstDiff = offLines;
                        offLine = x ?? "<eof>";
                        onLine = y ?? "<eof>";
                        diffSection = sectionName;
                        diffLocation = "section=" + sectionName;
                        diffColumn = "<eof>";
                        diffColumnOffset = 0;
                    }
                    break;
                }

                bool lx = IsLegend(x);
                bool ly = IsLegend(y);
                if (lx || ly)
                {
                    if (x.StartsWith("COUNTERS ")) offCounters = x;
                    if (y.StartsWith("COUNTERS ")) onCounters = y;
                    if (!lx || !ly || LegendKind(x) != LegendKind(y))
                    {
                        if (firstDiff < 0)
                        {
                            firstDiff = offLines;
                            offLine = x; onLine = y; diffSection = sectionName;
                            diffLocation = "section=" + sectionName;
                            diffColumn = "<legend>";
                            diffColumnOffset = 0;
                        }
                    }
                    continue;
                }

                if (x.StartsWith("TABLE BEGIN "))
                {
                    sectionName = "TABLE " + x.Substring(12).Trim();
                    section = null;
                }
                else if (x.StartsWith("TABLE COLUMNS "))
                {
                    section = ParseColumns(x);
                    sections[sectionName] = section;
                }
                else if (x.StartsWith("LISTING BEGIN"))
                {
                    sectionName = "LISTING";
                    section = null;
                }

                Bump(offCounts, sectionName);
                Bump(onCounts, sectionName);
                if (x.StartsWith("ROW "))
                {
                    offRowsTotal++; onRowsTotal++;
                    int sp = x.IndexOf(' ');
                    int sp2 = sp > 0 ? x.IndexOf(' ', sp + 1) : -1;
                    string table = sp2 > 0 ? x.Substring(sp + 1, sp2 - sp - 1) : "?";
                    Bump(offRows, table);
                    Bump(onRows, table);
                }

                if (x != y && firstDiff < 0)
                {
                    firstDiff = offLines;
                    offLine = x; onLine = y; diffSection = sectionName;
                    int limit = Math.Min(x.Length, y.Length);
                    int i = 0;
                    while (i < limit && x[i] == y[i]) i++;
                    diffColumnOffset = i;
                    diffColumn = ColumnAt(x, section, i);
                    if (x.StartsWith("ROW "))
                    {
                        diffLocation = LocateRow(x);
                        if (diffColumn == "<before-first-column>") diffColumn = "key";
                    }
                    else if (x.StartsWith("LINST ") || x.StartsWith("LDATA "))
                    {
                        diffLocation = "address=" + x.Substring(6).Split(' ')[0];
                    }
                    else if (x.StartsWith("LCU "))
                    {
                        diffLocation = "codeunit=" + x.Substring(4).Split(' ')[0];
                    }
                    else
                    {
                        diffLocation = "section=" + sectionName;
                    }
                }
            }
        }

        bool equal = firstDiff < 0;
        Console.WriteLine("FILE " + label);
        Console.WriteLine("EQUAL=" + (equal ? "true" : "false"));
        Console.WriteLine("OFF_LINES=" + offLines + " ON_LINES=" + onLines);
        Console.WriteLine("OFF_ROW_LINES=" + offRowsTotal + " ON_ROW_LINES=" + onRowsTotal);
        foreach (string k in offCounts.Keys)
        {
            long ov = offCounts[k];
            long nv;
            onCounts.TryGetValue(k, out nv);
            Console.WriteLine("SECTION " + k + " off=" + ov + " on=" + nv);
        }
        foreach (string k in onCounts.Keys)
        {
            if (!offCounts.ContainsKey(k))
                Console.WriteLine("SECTION " + k + " off=0 on=" + onCounts[k]);
        }
        foreach (string k in offRows.Keys)
        {
            long nv;
            onRows.TryGetValue(k, out nv);
            Console.WriteLine("ROWS " + k + " off=" + offRows[k] + " on=" + nv);
        }
        OffCounters = offCounters;
        OnCounters = onCounters;
        if (offCounters != null) Console.WriteLine("COUNTERS_OFF " + offCounters);
        if (onCounters != null) Console.WriteLine("COUNTERS_ON " + onCounters);

        if (!equal)
        {
            Console.WriteLine("FIRST_DIFF line=" + firstDiff + " section=" + diffSection);
            Console.WriteLine("FAIL " + diffLocation + " column=" + diffColumn +
                              " charOffset=" + diffColumnOffset);
            Console.WriteLine("OFF_LINE " + Truncate(offLine));
            Console.WriteLine("ON_LINE " + Truncate(onLine));
        }
        return equal;
    }
}
'@

Add-Type -TypeDefinition $source -Language CSharp | Out-Null

$equal = [CodeRowGate]::Compare($Off, $On, $Label)

# Counter gates are part of the acceptance, not decoration: a row-equal run
# may still have taken the Java path. OFF must be the Java baseline, ON must
# be fully native (no Java point/iteration reads, no fallback warning).
$report = New-Object System.Collections.Generic.List[string]
$countersOff = [CodeRowGate]::OffCounters
$countersOn = [CodeRowGate]::OnCounters

function Get-Counter([string]$text, [string]$name) {
    if (-not $text) { return $null }
    $m = [regex]::Match($text, '(?:^| )' + [regex]::Escape($name) + '=([^ ]+)')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

$failed = -not $equal
foreach ($pair in @(@{ Name = 'OFF'; Text = $countersOff }, @{ Name = 'ON'; Text = $countersOn })) {
    $text = $pair.Text
    if (-not $text) {
        $report.Add("CHECK $($pair.Name).counters FAIL missing COUNTERS line")
        $failed = $true
        continue
    }
    $active = Get-Counter $text 'active'
    $javaPoints = Get-Counter $text 'javaPointReads'
    $javaIter = Get-Counter $text 'javaIterationReads'
    $fallback = Get-Counter $text 'fallbackWarnings'
    if ($pair.Name -eq 'ON') {
        Write-Output "EXPECT $Expect"
        switch ($Expect) {
            'Native' {
                if ($active -ne 'true') { $report.Add("CHECK ON.active FAIL active=$active"); $failed = $true }
                else { $report.Add('CHECK ON.active PASS') }
                if ($javaPoints -ne '0') { $report.Add("CHECK ON.javaPointReads FAIL javaPointReads=$javaPoints"); $failed = $true }
                else { $report.Add('CHECK ON.javaPointReads PASS') }
                if ($javaIter -ne '0') { $report.Add("CHECK ON.javaIterationReads FAIL javaIterationReads=$javaIter"); $failed = $true }
                else { $report.Add('CHECK ON.javaIterationReads PASS') }
                if ($fallback -ne '0') { $report.Add("CHECK ON.fallbackWarnings FAIL fallbackWarnings=$fallback"); $failed = $true }
                else { $report.Add('CHECK ON.fallbackWarnings PASS') }
            }
            'Fallback' {
                if ($active -ne 'false') { $report.Add("CHECK ON.active FAIL active=$active"); $failed = $true }
                else { $report.Add('CHECK ON.active PASS') }
                if (-not $javaPoints -or [int]$javaPoints -le 0) {
                    $report.Add("CHECK ON.javaPointReads FAIL javaPointReads=$javaPoints"); $failed = $true
                }
                else { $report.Add('CHECK ON.javaPointReads PASS') }
                if (-not $fallback -or [int]$fallback -le 0) {
                    $report.Add("CHECK ON.fallbackWarnings FAIL fallbackWarnings=$fallback"); $failed = $true
                }
                else { $report.Add('CHECK ON.fallbackWarnings PASS') }
            }
            'Java' {
                if ($active -ne 'false') { $report.Add("CHECK ON.active FAIL active=$active"); $failed = $true }
                else { $report.Add('CHECK ON.active PASS') }
                if (-not $javaPoints -or [int]$javaPoints -le 0) {
                    $report.Add("CHECK ON.javaPointReads FAIL javaPointReads=$javaPoints"); $failed = $true
                }
                else { $report.Add('CHECK ON.javaPointReads PASS') }
                if ($fallback -ne '0') { $report.Add("CHECK ON.fallbackWarnings FAIL fallbackWarnings=$fallback"); $failed = $true }
                else { $report.Add('CHECK ON.fallbackWarnings PASS') }
            }
        }
    }
    else {
        if ($active -ne 'false') { $report.Add("CHECK OFF.active FAIL active=$active"); $failed = $true }
        else { $report.Add('CHECK OFF.active PASS') }
        if (-not $javaPoints -or [int]$javaPoints -le 0) {
            $report.Add("CHECK OFF.javaPointReads FAIL javaPointReads=$javaPoints")
            $failed = $true
        }
        else { $report.Add('CHECK OFF.javaPointReads PASS') }
    }
}

foreach ($line in $report) { Write-Output $line }

# Pinned baseline check (2026-12-12 review): when the caller supplies
# -ExpectRows, the OFF leg's ROW-line total must match it exactly, so both
# legs shrinking together can no longer pass as "baseline equal". The gate
# counts the same quantity the C# comparator reports as offRowsTotal (lines
# starting with "ROW ").
if ($ExpectRows -gt 0) {
    $offRowCount = 0L
    $reader = New-Object IO.StreamReader($Off, [Text.Encoding]::UTF8)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if ($line.StartsWith('ROW ')) { $offRowCount++ }
        }
    }
    finally { $reader.Dispose() }
    if ($offRowCount -ne $ExpectRows) {
        Write-Output "CHECK baseline.rows FAIL expected=$ExpectRows actual=$offRowCount"
        $failed = $true
    }
    else {
        Write-Output "CHECK baseline.rows PASS rows=$offRowCount"
    }
}

if ($failed) {
    Write-Output "GATE FAIL $Label"
    exit 1
}
Write-Output "GATE PASS $Label"
exit 0
