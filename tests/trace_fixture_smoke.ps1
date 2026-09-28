#requires -Version 7.0
param([Parameter(Mandatory)][string]$Fixtures64,[Parameter(Mandatory)][string]$Fixtures86,[Parameter(Mandatory)][string]$EvidenceDir)
$ErrorActionPreference='Stop'
[IO.Directory]::CreateDirectory($EvidenceDir)|Out-Null
$results=@()
foreach($entry in @(@{Arch='x64';Dir=$Fixtures64},@{Arch='x86';Dir=$Fixtures86})){
 $exe=[IO.Path]::GetFullPath((Join-Path $entry.Dir 'trace_fixture.exe'))
 $start=[Diagnostics.ProcessStartInfo]::new($exe)
 $start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 $process=[Diagnostics.Process]::Start($start)
 $lines=[Collections.Generic.List[string]]::new()
 function Read-Oracle {
  $pending=$process.StandardOutput.ReadLineAsync()
  if(-not $pending.Wait(5000)){throw 'Owned fixture oracle timed out'}
  $line=$pending.Result
  if(-not $line){throw 'Owned fixture oracle ended unexpectedly'}
  $lines.Add($line)
  return ($line|ConvertFrom-Json)
 }
 try {
  $ready=Read-Oracle
  $driverTicks=$process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString()
  if($ready.kind -cne 'ready' -or $ready.pid -ne $process.Id -or $ready.creationTimeTicks -cne $driverTicks -or $ready.architecture -cne $entry.Arch -or $ready.path -ine $exe){throw 'Independent fixture identity mismatch'}
  $process.StandardInput.WriteLine('h');$before=Read-Oracle
  $process.StandardInput.WriteLine('g');$call=Read-Oracle
  if($call.kind -cne 'call' -or $call.expectedCount -ne 1 -or $call.totalCalls -ne 1 -or $call.pid -ne $process.Id -or $call.tid -le 0 -or $call.month -lt 1 -or $call.month -gt 12){throw 'Fixture call oracle mismatch'}
  Start-Sleep -Milliseconds 60
  $process.StandardInput.WriteLine('h');$after=Read-Oracle
  if($after.value -le $before.value -or $after.totalCalls -ne 1){throw 'Fixture heartbeat did not advance'}
  $process.StandardInput.WriteLine('q')
  if(-not $process.WaitForExit(5000) -or $process.ExitCode -ne 0){throw 'Fixture did not naturally exit zero'}
  $results+=[pscustomobject]@{Case='N2-FIXTURE-ORACLE';Architecture=$entry.Arch;Status='PASS';Source='REAL_OS owned fixture WITHOUT attach';Binary=$exe;Sha256=(Get-FileHash $exe).Hash.ToLowerInvariant();Pid=$ready.pid;CreationTimeTicks=$driverTicks;ExpectedCalls=1;ObservedOracleCalls=$call.totalCalls;ExitCode=$process.ExitCode;TraceStatus='NOT_RUN'}
 } finally {
  $lines|Set-Content (Join-Path $EvidenceDir ($entry.Arch+'-oracle.jsonl')) -Encoding utf8
  if(-not $process.HasExited){$process.StandardInput.Close();$null=$process.WaitForExit(5000)}
  $process.Dispose()
 }
}
$results|ConvertTo-Json -Depth 6|Set-Content (Join-Path $EvidenceDir 'results.json') -Encoding utf8
$results|Format-Table Case,Architecture,Status,Source
