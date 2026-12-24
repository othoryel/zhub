# Shared, offline input checks. Nothing here executes an input image.
function Get-ZHubReleaseEpoch {
    $raw = [Environment]::GetEnvironmentVariable('SOURCE_DATE_EPOCH')
    if ($null -eq $raw) { return }
    [long]$seconds = 0
    if ($raw -notmatch '^[0-9]+$' -or
        ![long]::TryParse($raw, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$seconds) -or
        $seconds -lt 315532800 -or $seconds -gt 4354819199) {
        throw 'SOURCE_DATE_EPOCH must be an integer Unix timestamp in the ZIP UTC range 1980-01-01 through 2107-12-31.'
    }
    # DOS ZIP timestamps have two-second precision. Never round into the future.
    return [DateTimeOffset]::FromUnixTimeSeconds($seconds - ($seconds % 2))
}

function Assert-ZHubPEArchitecture([string]$Path, [switch]$Startup) {
    $name = [IO.Path]::GetFileName($Path)
    $expectedMachine = if ($Startup) { 0x014C } else { 0x8664 }
    $expectedMagic = if ($Startup) { 0x010B } else { 0x020B }
    $label = if ($Startup) { 'x86 (I386/PE32) NSIS launcher' } else { 'AMD64 (PE32+) executable' }
    $stream = $null
    $reader = $null
    try {
        $stream = [IO.File]::OpenRead($Path)
        $reader = [IO.BinaryReader]::new($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) {
            throw 'Missing MZ header.'
        }
        [void]$stream.Seek(0x3C, [IO.SeekOrigin]::Begin)
        $peOffset = $reader.ReadUInt32()
        if ($peOffset + 26 -gt $stream.Length) {
            throw 'Truncated PE offset.'
        }
        [void]$stream.Seek($peOffset, [IO.SeekOrigin]::Begin)
        if ($reader.ReadUInt32() -ne 0x00004550) {
            throw 'Missing PE signature.'
        }
        $machine = [int]$reader.ReadUInt16()
        $sections = [int]$reader.ReadUInt16()
        [void]$stream.Seek(12, [IO.SeekOrigin]::Current)
        $optSize = [int]$reader.ReadUInt16()
        $flags = [int]$reader.ReadUInt16()
        $magic = if ($optSize -ge 2) { [int]$reader.ReadUInt16() } else { 0 }
        $valid = $sections -gt 0 -and $machine -eq $expectedMachine -and
            $magic -eq $expectedMagic -and ($flags -band 2) -ne 0 -and ($flags -band 8192) -eq 0
    } catch { throw "Expected $label in ${name}: cannot read PE header." }
    finally {
        if ($reader) { $reader.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
    if (!$valid) { throw "Expected $label in ${name}; found 0x$($machine.ToString('X4'))/0x$($magic.ToString('X4')) or a non-application image." }
}
