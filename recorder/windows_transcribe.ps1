param([cultureinfo]$Language = [cultureinfo]::CurrentUICulture)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Speech
$format = [System.Speech.AudioFormat.SpeechAudioFormatInfo]::new(48000, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono)
$buffer = [IO.MemoryStream]::new(2880000)
$inputStream = [Console]::OpenStandardInput()
$chunk = [byte[]]::new(8192)
$engine = $bytes = $null
try {
    while (($count = $inputStream.Read($chunk, 0, $chunk.Length)) -gt 0) {
        if ($buffer.Length + $count -gt $buffer.Capacity) { throw 'PCM limit exceeded' }
        $buffer.Write($chunk, 0, $count)
    }
    if ($buffer.Length -eq 0 -or $buffer.Length % 2) { throw 'Invalid PCM' }
    $buffer.Position = 0
    $engine = [System.Speech.Recognition.SpeechRecognitionEngine]::new($Language)
    $engine.LoadGrammar([System.Speech.Recognition.DictationGrammar]::new())
    $engine.SetInputToAudioStream($buffer, $format)
    $lines = while ($engine.AudioState -ne [System.Speech.Recognition.AudioState]::Stopped -or $buffer.Position -eq 0) {
        $result = $engine.Recognize()
        if (!$result) { break }
        $result.Text
        if ($buffer.Position -eq $buffer.Length) { break }
    }
    $text = ($lines -join ' ').Trim()
    if (!$text) { exit 2 }
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    [Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
} finally {
    if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    [Array]::Clear($buffer.GetBuffer(), 0, $buffer.Capacity)
    [Array]::Clear($chunk, 0, $chunk.Length)
    if ($null -ne $engine) { $engine.Dispose() }
    $buffer.Dispose()
}
