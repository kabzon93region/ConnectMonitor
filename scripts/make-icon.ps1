# Generates assets\connectmonitor.ico from code: no external image and no editor are used.
#
# The mark is a local socket (grey bar), a link (light line) and the remote endpoint
# (green dot) on the dark surface of the window. Every size is drawn again at its own
# scale, so the small sizes stay readable instead of being a downscaled blur.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-icon.ps1 [-OutFile <path>] [-Preview <png>]

param(
    [string]$OutFile,
    [string]$Preview
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutFile) { $OutFile = Join-Path $root 'assets\connectmonitor.ico' }
if (-not $Preview) { $Preview = Join-Path $root 'artifacts\connectmonitor-icon-256.png' }

$logDir = Join-Path $env:TEMP 'connectmonitor-icon'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$log = Join-Path $logDir ('make-icon-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
function Log([string]$level, [string]$message) {
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $level, $message
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Log INFO ('start: icon generator, output=' + $OutFile + ', log=' + $log)

$surface = [System.Drawing.Color]::FromArgb(255, 30, 30, 30)
$edge = [System.Drawing.Color]::FromArgb(255, 63, 63, 70)
$socket = [System.Drawing.Color]::FromArgb(255, 156, 156, 156)
$wire = [System.Drawing.Color]::FromArgb(255, 214, 214, 214)
$endpoint = [System.Drawing.Color]::FromArgb(255, 63, 185, 80)

function New-RoundedPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    if ($r -le 0.01) {
        $path.AddRectangle((New-Object System.Drawing.RectangleF($x, $y, $w, $h)))
        return $path
    }

    $d = $r * 2
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-MarkBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.Clear([System.Drawing.Color]::Transparent)

        $s = [single]$size

        # Surface: the same dark plate as the window, with a thin edge.
        $inset = [single]($s * 0.02)
        $plate = New-RoundedPath $inset $inset ($s - 2 * $inset) ($s - 2 * $inset) ([single]($s * 0.2))
        $plateBrush = New-Object System.Drawing.SolidBrush($surface)
        $edgePen = New-Object System.Drawing.Pen($edge, ([single]([Math]::Max(1.0, $s * 0.02))))
        try {
            $g.FillPath($plateBrush, $plate)
            $g.DrawPath($edgePen, $plate)
        }
        finally {
            $plateBrush.Dispose()
            $edgePen.Dispose()
            $plate.Dispose()
        }

        # Local socket: the bar the process listens on.
        $bar = New-RoundedPath ([single]($s * 0.17)) ([single]($s * 0.24)) ([single]($s * 0.16)) ([single]($s * 0.52)) ([single]($s * 0.05))
        $barBrush = New-Object System.Drawing.SolidBrush($socket)
        try {
            $g.FillPath($barBrush, $bar)
        }
        finally {
            $barBrush.Dispose()
            $bar.Dispose()
        }

        # Wire: one established link, drawn with round ends so it stays smooth when small.
        $wirePen = New-Object System.Drawing.Pen($wire, ([single]([Math]::Max(1.2, $s * 0.1))))
        $wirePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $wirePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        try {
            $g.DrawLine($wirePen, ([single]($s * 0.36)), ([single]($s * 0.5)), ([single]($s * 0.56)), ([single]($s * 0.5)))
        }
        finally {
            $wirePen.Dispose()
        }

        # Remote endpoint: the green dot of a confirmed connection.
        $dotSize = [single]($s * 0.32)
        $dot = New-RoundedPath ([single]($s * 0.6)) ([single](($s - $dotSize) / 2)) $dotSize $dotSize ([single]($dotSize / 2))
        $dotBrush = New-Object System.Drawing.SolidBrush($endpoint)
        try {
            $g.FillPath($dotBrush, $dot)
        }
        finally {
            $dotBrush.Dispose()
            $dot.Dispose()
        }

        return $bmp
    }
    catch {
        $g.Dispose()
        $bmp.Dispose()
        throw
    }
    finally {
        $g.Dispose()
    }
}

function Get-DibBytes([System.Drawing.Bitmap]$bmp) {
    # A 32-bit DIB frame with an empty AND mask: Explorer, NSIS and WPF all read it,
    # while PNG-compressed frames are still treated unevenly by these readers.
    $width = $bmp.Width
    $height = $bmp.Height
    $rect = New-Object System.Drawing.Rectangle(0, 0, $width, $height)
    $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $stride = $data.Stride
        $raw = New-Object byte[] ($stride * $height)
        [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $raw, 0, $raw.Length)
    }
    finally {
        $bmp.UnlockBits($data)
    }

    $stream = New-Object System.IO.MemoryStream
    $writer = New-Object System.IO.BinaryWriter($stream)
    try {
        # BITMAPINFOHEADER: the height covers the colour image and the mask below it.
        $writer.Write([uint32]40)
        $writer.Write([int32]$width)
        $writer.Write([int32]($height * 2))
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]0)
        $writer.Write([uint32]0)
        $writer.Write([int32]0)
        $writer.Write([int32]0)
        $writer.Write([uint32]0)
        $writer.Write([uint32]0)

        # Pixels are stored bottom-up.
        for ($row = $height - 1; $row -ge 0; $row--) {
            $writer.Write($raw, $row * $stride, $width * 4)
        }

        # AND mask: every pixel is taken from the colour image, so all bits stay zero.
        $maskStride = [int]([Math]::Ceiling($width / 32.0) * 4)
        $emptyMask = New-Object byte[] $maskStride
        for ($row = 0; $row -lt $height; $row++) {
            $writer.Write($emptyMask, 0, $maskStride)
        }

        $writer.Flush()
        return $stream.ToArray()
    }
    finally {
        $writer.Dispose()
        $stream.Dispose()
    }
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$frames = New-Object 'System.Collections.Generic.List[byte[]]'
Log INFO '== stage 1/3: draw every size =='
foreach ($size in $sizes) {
    $bmp = New-MarkBitmap $size
    try {
        $frames.Add((Get-DibBytes $bmp))
        Log INFO ('  {0}x{0}: {1} bytes dib' -f $size, $frames[$frames.Count - 1].Length)
    }
    finally {
        $bmp.Dispose()
    }
}

Log INFO '== stage 2/3: write the ico container =='
$dir = Split-Path -Parent $OutFile
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

$stream = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter($stream)
try {
    $writer.Write([uint16]0)                 # reserved
    $writer.Write([uint16]1)                 # type: icon
    $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($index = 0; $index -lt $sizes.Count; $index++) {
        $size = $sizes[$index]
        $bytes = $frames[$index]
        # The header stores 256 as 0; a 255 there would describe a frame of the wrong size.
        $stored = if ($size -ge 256) { 0 } else { $size }
        $writer.Write([byte]$stored)
        $writer.Write([byte]$stored)
        $writer.Write([byte]0)                # palette colours
        $writer.Write([byte]0)                # reserved
        $writer.Write([uint16]1)              # planes
        $writer.Write([uint16]32)             # bits per pixel
        $writer.Write([uint32]$bytes.Length)
        $writer.Write([uint32]$offset)
        $offset += $bytes.Length
    }

    foreach ($bytes in $frames) {
        $writer.Write($bytes)
    }

    $writer.Flush()
    [System.IO.File]::WriteAllBytes($OutFile, $stream.ToArray())
}
finally {
    $writer.Dispose()
    $stream.Dispose()
}
$fileInfo = Get-Item -LiteralPath $OutFile
Log INFO ('  ' + $OutFile + ': ' + $fileInfo.Length + ' bytes')

Log INFO '== stage 3/3: read the icon back =='
# The container table first: it is what Explorer, NSIS and the compiler read. A frame of
# 256 is stored as 0 by the format, everything else carries its own size.
$container = [System.IO.File]::ReadAllBytes($OutFile)
$entries = [BitConverter]::ToUInt16($container, 4)
if ($entries -ne $sizes.Count) {
    throw ('the icon holds {0} entries, expected {1}' -f $entries, $sizes.Count)
}

for ($index = 0; $index -lt $entries; $index++) {
    $base = 6 + 16 * $index
    $stored = [int]$container[$base]
    $declared = if ($stored -eq 0) { 256 } else { $stored }
    $bits = [BitConverter]::ToUInt16($container, $base + 6)
    $length = [BitConverter]::ToUInt32($container, $base + 8)
    $expected = 40 + $declared * $declared * 4 + [int]([Math]::Ceiling($declared / 32.0) * 4) * $declared
    Log INFO ('  entry {0}: stored={1} size={2} bpp={3} bytes={4} expected={5}' -f $index, $stored, $declared, $bits, $length, $expected)
    if ($declared -ne $sizes[$index]) { throw ('entry {0} declares {1}, expected {2}' -f $index, $declared, $sizes[$index]) }
    if ($bits -ne 32) { throw ('entry {0} is {1} bpp, expected 32' -f $index, $bits) }
    if ($length -ne $expected) { throw ('entry {0} holds {1} bytes, expected {2}' -f $index, $length, $expected) }
}

$readBack = New-Object System.Drawing.Icon($OutFile)
try {
    foreach ($size in $sizes) {
        if ($size -ge 256) {
            # The 256 frame is checked by the container above: .NET cannot take it apart again,
            # so the probe below only records which frame it actually hands out.
            $bigFrame = New-Object System.Drawing.Icon($OutFile, 256, 256)
            try {
                Log INFO ('  large frame requested 256: got {0}x{1}' -f $bigFrame.Width, $bigFrame.Height)
            }
            finally {
                $bigFrame.Dispose()
            }
            continue
        }

        $frame = New-Object System.Drawing.Icon($OutFile, $size, $size)
        try {
            Log INFO ('  frame {0}: {1}x{2}' -f $size, $frame.Width, $frame.Height)
            if ($frame.Width -ne $size) { throw ('frame {0} came back as {1}' -f $size, $frame.Width) }
        }
        finally {
            $frame.Dispose()
        }
    }
}
finally {
    $readBack.Dispose()
}

if ($Preview) {
    $previewDir = Split-Path -Parent $Preview
    if (-not (Test-Path -LiteralPath $previewDir)) { New-Item -ItemType Directory -Path $previewDir -Force | Out-Null }
    $big = New-MarkBitmap 256
    try {
        $big.Save($Preview, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $big.Dispose()
    }
    Log INFO ('  preview: ' + $Preview)
}

$hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
Log INFO ('result: OK, frames={0}, sha256={1}, log={2}' -f $sizes.Count, $hash, $log)
