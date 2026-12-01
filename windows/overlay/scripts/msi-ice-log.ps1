function Assert-MsiIceLog([string]$Path) {
    # MsiVal2 writes its -l report as UTF-16LE without a BOM. Classify each
    # record by its Type column. An INFO description can discuss an error.
    $records = [IO.File]::ReadAllLines($Path, [Text.Encoding]::Unicode)
    $ids = [Collections.Generic.HashSet[string]]::new()
    foreach ($record in $records) {
        if ([string]::IsNullOrWhiteSpace($record)) { continue }
        if ($record -notmatch '^\s*(ICE[0-9]{2,3})\s+INFO\s+\S') {
            throw 'MsiVal2 reported a warning, error, or unrecognized record'
        }
        [void]$ids.Add($Matches[1])
    }
    if (!$ids.Contains('ICE01') -or !$ids.Contains('ICE105')) {
        throw 'Full SDK validation report is missing its expected first or last check'
    }
}
