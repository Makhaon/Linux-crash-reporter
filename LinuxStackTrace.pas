unit LinuxStackTrace;

{ ---------------------------------------------------------------------------
  Exception report for Linux.

  Section order:
    1 Application        2 Exception         3 User              4 Active Controls
    5 Computer           6 Operating System  7 Network
    Call Stack Information (exception thread + list of all process threads)
    Modules Information  Process Information Assembler Information (code dump)

--------------------------------------------------------------------------- }

{$POINTERMATH ON}
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}

interface

uses
  System.SysUtils;

procedure StackTraceEnable;
procedure StackTraceDisable;

{ Full report for an arbitrary exception (the stack is passed in ready-made). }
function BuildExceptionReport(E: Exception; ExceptAddr: Pointer;
  const Frames: array of Pointer): string;

var
  { Behaviour on an error INSIDE the reporter:
      False - the error is caught but NOT swallowed: its text and (if it could be
              captured) its own stack go to WriteLog, into the report in place of the
              failed value/section and into E.StackTrace; if the report cannot be built
              at all, an emergency file ExceptionReporterFailure_*.txt with raw addresses is written;
      True  - after logging, the exception is re-raised
              (for debugging the reporter itself; it will replace the original exception!). }
  ReporterRaiseErrors: Boolean = False;

  { how many times per session a full report is written for the same ID;
    after that only the counter is increased and a line is written to the log }
  MaxReportsPerId: Integer = 3;
  MaxStackFrames: Integer = 64;
  PrgVersion: string = '1.0';
  LogDir: string = '';

  { Section 4 "Active Controls". Called only if the exception is in the main thread.
    Example for FMX (in a unit that uses FMX.Forms):
      ActiveControlsProc :=
        function: string
        begin
          Result := '';
          if Screen.ActiveForm <> nil then
          begin
            Result := '4.1|Form Class|' + Screen.ActiveForm.ClassName + sLineBreak +
                      '4.2|Form Text|'  + Screen.ActiveForm.Caption;
            if Screen.ActiveForm.Focused <> nil then
              Result := Result + sLineBreak + '4.3|Control Class|' +
                TObject(Screen.ActiveForm.Focused.GetObject).ClassName;
          end;
        end;
    Format: lines "number|name|value". }
  ActiveControlsProc: TFunc<string>;

implementation

uses
  System.Classes,
  System.IOUtils,
  System.StrUtils,
  System.SyncObjs,
  System.Math,
  System.DateUtils,
  System.TimeSpan,
  System.Generics.Collections,
  System.Generics.Defaults,
  Posix.Base,
  Posix.Unistd,
  DwarfLineInfo;

{$I BuildDate.inc}

{ ------------------------------------------------------------------ libc --- }

const
  LIBC_SO  = 'libc.so.6';
  LIBDL_SO = 'libdl.so.2';
  AF_INET = 2;
  AF_INET6 = 10;
  IFF_UP = $1;
  IFF_LOOPBACK = $8;
  SYS_gettid = 186; // x86-64
  _SC_CLK_TCK = 2;
  PT_NOTE = 4;
  NT_GNU_BUILD_ID = 3;

type
  PIfAddrs = ^TIfAddrs;
  TIfAddrs = record
    ifa_next: PIfAddrs;
    ifa_name: PAnsiChar;
    ifa_flags: Cardinal;
    ifa_addr: PByte;
    ifa_netmask: PByte;
    ifa_ifu: Pointer;
    ifa_data: Pointer;
  end;

  TStatVfs = record
    f_bsize, f_frsize, f_blocks, f_bfree, f_bavail,
    f_files, f_ffree, f_favail, f_fsid, f_flag, f_namemax: UInt64;
    spare: array[0..15] of Integer; // size reserve
  end;

  PPasswd = ^TPasswd;
  TPasswd = record
    pw_name: PAnsiChar;
    pw_passwd: PAnsiChar;
    pw_uid: Cardinal;
    pw_gid: Cardinal;
    pw_gecos: PAnsiChar;
    pw_dir: PAnsiChar;
    pw_shell: PAnsiChar;
  end;

  TMallInfo2 = record
    arena, ordblks, smblks, hblks, hblkhd, usmblks, fsmblks, uordblks, fordblks, keepcost: NativeUInt;
  end;
  TMallInfo = record
    arena, ordblks, smblks, hblks, hblkhd, usmblks, fsmblks, uordblks, fordblks, keepcost: Integer;
  end;
  TMallInfo2Func = function: TMallInfo2; cdecl;
  TMallInfoFunc = function: TMallInfo; cdecl;

  TElf64Phdr = packed record
    p_type, p_flags: Cardinal;
    p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align: UInt64;
  end;
  PElf64Phdr = ^TElf64Phdr;
  Tdl_phdr_info = record
    dlpi_addr: UInt64;
    dlpi_name: PAnsiChar;
    dlpi_phdr: PElf64Phdr;
    dlpi_phnum: Word;
  end;
  Pdl_phdr_info = ^Tdl_phdr_info;
  TPhdrCallback = function(Info: Pdl_phdr_info; Size: NativeUInt; Data: Pointer): Integer; cdecl;

function c_backtrace(Buffer: PPointer; Size: Integer): Integer; cdecl; external LIBC_SO name 'backtrace';
function c_getifaddrs(var Ifap: PIfAddrs): Integer; cdecl; external LIBC_SO name 'getifaddrs';
procedure c_freeifaddrs(Ifa: PIfAddrs); cdecl; external LIBC_SO name 'freeifaddrs';
function c_statvfs(Path: PAnsiChar; var Buf: TStatVfs): Integer; cdecl; external LIBC_SO name 'statvfs';
function c_geteuid: Cardinal; cdecl; external LIBC_SO name 'geteuid';
function c_getpwuid(Uid: Cardinal): PPasswd; cdecl; external LIBC_SO name 'getpwuid';
function c_getpid: Integer; cdecl; external LIBC_SO name 'getpid';
function c_getppid: Integer; cdecl; external LIBC_SO name 'getppid';
function c_syscall(Num: NativeInt): NativeInt; cdecl; external LIBC_SO name 'syscall';
function c_sysconf(Name: Integer): NativeInt; cdecl; external LIBC_SO name 'sysconf';
function c_gnu_get_libc_version: PAnsiChar; cdecl; external LIBC_SO name 'gnu_get_libc_version';
function c_readlink(Path: PAnsiChar; Buf: PAnsiChar; Size: NativeUInt): NativeInt; cdecl; external LIBC_SO name 'readlink';
function c_dl_iterate_phdr(Cb: TPhdrCallback; Data: Pointer): Integer; cdecl; external LIBC_SO name 'dl_iterate_phdr';
function c_dlsym(Handle: Pointer; Name: PAnsiChar): Pointer; cdecl; external LIBDL_SO name 'dlsym';

{ --------------------------------------------------------------- globals --- }

const
  DefaultSkip = {$IF CompilerVersion >= 37} 4 {$ELSE} 5 {$ENDIF}; // Delphi 13 / Delphi 12
  ValueIndent = 31; // width of "  5.12 Virtual Machine     : "

type
  { does not change while running - collected once }
  TStaticInfo = record
    Loaded: Boolean;
    UserId, UserName, UserGroups, UserCaps, UserAdmin: string;
    Host, Cpu, TotalMem, Display, Dpi, Video, Printer, VM: string;
    OsType, OsBuild, OsUpdate, Lang, Charset, TimeZone, Glibc, Desktop: string;
  end;

var
  Lock: TObject;
  IdCounters: TDictionary<string, Integer>;
  SInfo: TStaticInfo;
  ProcessStart: TDateTime;
  ExeFile: string;

threadvar
  InHook: Boolean;
  // stack of an exception raised inside the reporter (raw addresses, not resolved)
  InnerCount: Integer;
  InnerFrames: array[0..31] of Pointer;

{ ------------------------------------------------------------ formatting --- }

function Section(const Title: string): string;
begin
  Result := sLineBreak + Title + ':' + sLineBreak + StringOfChar('-', 70) + sLineBreak;
end;

{ "  5.12 Virtual Machine     : value"; multi-line values are aligned }
function Item(const Num, Name, Value: string): string;
begin
  Result := Format('  %-5s %-20s: %s', [Num, Name,
    StringReplace(Value, sLineBreak, sLineBreak + StringOfChar(' ', ValueIndent), [rfReplaceAll])]) +
    sLineBreak;
end;

function FmtBytes(N: UInt64): string;
const
  Units: array[0..4] of string = ('b', 'Kb', 'Mb', 'Gb', 'Tb');
var
  V: Double;
  U: Integer;
begin
  V := N; U := 0;
  while (V >= 1024) and (U < High(Units)) do begin V := V / 1024; Inc(U); end;
  Result := Format('%d (%.2f %s)', [N, V, Units[U]], TFormatSettings.Invariant);
end;

function FmtDuration(Sec: Int64): string;
var D, H, M, S: Int64;
begin
  D := Sec div 86400; H := (Sec mod 86400) div 3600;
  M := (Sec mod 3600) div 60; S := Sec mod 60;
  Result := '';
  if D > 0 then Result := Result + Format('%d day(s), ', [D]);
  if (H > 0) or (D > 0) then Result := Result + Format('%d hour(s), ', [H]);
  if (M > 0) or (H > 0) or (D > 0) then Result := Result + Format('%d minute(s), ', [M]);
  Result := Result + Format('%d second(s)', [S]);
end;

function FmtDate(DT: TDateTime): string;
var Off: TTimeSpan; Sign: Char;
begin
  Off := TTimeZone.Local.GetUtcOffset(DT);
  if Off.Ticks < 0 then Sign := '-' else Sign := '+';
  Result := FormatDateTime('ddd, d mmm yyyy hh:nn:ss', DT, TFormatSettings.Invariant) +
    Format(' %s%.2d%.2d', [Sign, Abs(Off.Hours), Abs(Off.Minutes)]);
end;

function Hex16(V: UInt64): string;
begin
  Result := IntToHex(Int64(V), 16);
end;

function FormatTable(const Headers: array of string; const Rows: TArray<TArray<string>>;
  const Groups: TArray<string> = nil): string;
var
  W: TArray<Integer>;
  i, j, Total: Integer;
  SB: TStringBuilder;
  Sep: string;

  procedure Line(const Cells: array of string);
  var k: Integer;
  begin
    SB.Append('|');
    for k := 0 to High(W) do
    begin
      if k <= High(Cells) then SB.Append(Cells[k].PadRight(W[k])) else SB.Append(''.PadRight(W[k]));
      SB.Append('|');
    end;
    SB.Append(sLineBreak);
  end;

begin
  SetLength(W, Length(Headers));
  for i := 0 to High(Headers) do W[i] := Length(Headers[i]);
  for i := 0 to High(Rows) do
    for j := 0 to Min(High(Rows[i]), High(W)) do
      W[j] := Max(W[j], Length(Rows[i][j]));
  Total := 1;
  for i := 0 to High(W) do Inc(Total, W[i] + 1);
  Sep := StringOfChar('-', Total) + sLineBreak;
  SB := TStringBuilder.Create;
  try
    SB.Append(Sep);
    Line(Headers);
    SB.Append(Sep);
    for i := 0 to High(Groups) do
      SB.Append('|' + Groups[i].PadRight(Total - 2) + '|' + sLineBreak);
    if Length(Groups) > 0 then SB.Append(Sep);
    for i := 0 to High(Rows) do Line(Rows[i]);
    SB.Append(Sep);
    Result := SB.ToString;
  finally
    SB.Free;
  end;
end;

{ -------------------------------------------------------- error handling --- }

function RawFramesText(Count: Integer; const Frames: array of Pointer): string;
var i: Integer;
begin
  Result := '';
  for i := 0 to Min(Count, Length(Frames)) - 1 do
    Result := Result + '    $' + IntToHex(Int64(NativeUInt(Frames[i])), 16) + sLineBreak;
end;

procedure WriteLog(const s: string);
begin
 WriteLn(s);
end;

{ Report an error inside the reporter. Writes the text and the stack of this error
  (if it could be captured) to the log, returns the text to insert into the report.
  Does not raise itself - the caller decides whether to re-raise. }
function ReporterError(const Where: string; E: TObject): string;
var
  Stack: string;
  i: Integer;
begin
  if E is Exception then
    Result := 'REPORTER FAILURE in ' + Where + ': ' + E.ClassName + ': ' + Exception(E).Message
  else
    Result := 'REPORTER FAILURE in ' + Where + ': ' + E.ClassName;

  Stack := '';
  if InnerCount > 0 then
  begin
    // resolve the error stack; if this fails too, raw addresses remain
    try
      for i := 0 to Min(InnerCount, Length(InnerFrames)) - 1 do
        Stack := Stack + '    ' + DwarfBackTraceStr(InnerFrames[i]) + sLineBreak;
    except
      on E2: TObject do
        Stack := '    (resolving failed: ' + E2.ClassName + ')' + sLineBreak +
          RawFramesText(InnerCount, InnerFrames);
    end;
    InnerCount := 0;
  end;
  if Stack <> '' then
    Result := Result + sLineBreak + '  failure stack:' + sLineBreak + Stack;

  try
    WriteLog(Result);
  except
    on E3: TObject do
    begin
      {$I-}
      WriteLn(ErrOutput, Result);
      WriteLn(ErrOutput, 'WriteLog failed: ', E3.ClassName);
      {$I+}
    end;
  end;
end;

procedure DwarfErrorToLog(const Msg: string);
begin
  WriteLog('DwarfLineInfo: ' + Msg);
end;

{ A single report value: if obtaining it failed, the error text is used instead }
function SafeValue(const Name: string; const Getter: TFunc<string>): string;
begin
  try
    Result := Getter();
  except
    on E: TObject do
    begin
      Result := '<' + ReporterError('value "' + Name + '"', E) + '>';
      if ReporterRaiseErrors then raise;
    end;
  end;
end;

{ A report section: if building it failed, the error text replaces it, other sections survive }
function SafeSection(const Name: string; const Builder: TFunc<string>): string;
begin
  try
    Result := Builder();
  except
    on E: TObject do
    begin
      Result := Section(Name) + '  <' + ReporterError('section "' + Name + '"', E) + '>' + sLineBreak;
      if ReporterRaiseErrors then raise;
    end;
  end;
end;

{ ---------------------------------------------------------- /proc, /sys --- }

{ /proc and /sys files have zero size, read them in chunks.
  No file / no permission - empty string (this is not a reporter error). }
function ReadProcFile(const FileName: string): string;
var
  H, N: Integer;
  Buf: array[0..16383] of Byte;
  Data: TBytes;
  Len: Integer;
begin
  Result := '';
  H := FileOpen(FileName, fmOpenRead or fmShareDenyNone);
  if H < 0 then Exit;
  try
    Len := 0;
    repeat
      N := FileRead(H, Buf, SizeOf(Buf));
      if N > 0 then
      begin
        SetLength(Data, Len + N);
        Move(Buf, Data[Len], N);
        Inc(Len, N);
      end;
    until (N <= 0) or (Len > 4 * 1024 * 1024);
    Result := TEncoding.UTF8.GetString(Data);
  finally
    FileClose(H);
  end;
end;

function ReadLine1(const FileName: string): string;
var P: Integer;
begin
  Result := ReadProcFile(FileName);
  P := Pos(#10, Result);
  if P > 0 then SetLength(Result, P - 1);
  Result := Trim(Result);
end;

{ value of "Key:  value" from /proc/self/status, /proc/meminfo, /proc/cpuinfo ... }
function ProcValue(const Text, Key: string; Sep: Char = ':'): string;
var
  Line: string;
  P: Integer;
begin
  Result := '';
  for Line in Text.Split([#10]) do
  begin
    P := Pos(Sep, Line);
    if (P > 0) and SameText(Trim(Copy(Line, 1, P - 1)), Key) then
      Exit(Trim(Copy(Line, P + 1, MaxInt)));
  end;
end;

function KbToBytes(const S: string): UInt64;
var V: string;
begin
  V := Trim(StringReplace(S, 'kB', '', [rfIgnoreCase]));
  Result := StrToUInt64Def(V, 0) * 1024;
end;

function ReadLinkStr(const Path: string): string;
var
  Buf: array[0..4095] of AnsiChar;
  N: NativeInt;
  S, P: UTF8String;
begin
  P := UTF8String(Path);
  N := c_readlink(PAnsiChar(P), @Buf[0], Length(Buf) - 1);
  if N > 0 then
  begin
    SetString(S, PAnsiChar(@Buf[0]), N);
    Result := UTF8ToString(S);
  end
  else
    Result := '';
end;

{ fields of /proc/<...>/stat after "(comm)": index 0 = field 3 (state) }
function StatFields(const StatText: string): TArray<string>;
var P: Integer;
begin
  P := LastDelimiter(')', StatText);
  if P = 0 then Exit(nil);
  Result := Trim(Copy(StatText, P + 1, MaxInt)).Split([' ']);
end;

function ClkTck: Int64;
begin
  Result := c_sysconf(_SC_CLK_TCK);
  if Result <= 0 then Result := 100;
end;

function CountFiles(const Mask: string): Integer;
var SR: TSearchRec;
begin
  Result := 0;
  if FindFirst(Mask, faAnyFile, SR) = 0 then
  try
    repeat
      if (SR.Name <> '.') and (SR.Name <> '..') then Inc(Result);
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
end;

function ListDir(const Mask: string): TArray<string>;
var SR: TSearchRec;
begin
  Result := nil;
  if FindFirst(Mask, faAnyFile or faDirectory, SR) = 0 then
  try
    repeat
      if (SR.Name <> '.') and (SR.Name <> '..') then
        Result := Result + [SR.Name];
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
  TArray.Sort<string>(Result);
end;

function GetTid: Int64;
begin
  Result := c_syscall(SYS_gettid);
end;

{ ============================================================ 1 Application }

function ProcessStartTime: TDateTime;
var
  F: TArray<string>;
  Line: string;
  BTime, Ticks: Int64;
begin
  Result := 0;
  F := StatFields(ReadProcFile('/proc/self/stat'));
  if Length(F) < 20 then Exit;
  Ticks := StrToInt64Def(F[19], 0); // field 22: starttime
  BTime := 0;
  for Line in ReadProcFile('/proc/stat').Split([#10]) do
    if Line.StartsWith('btime ') then
      BTime := StrToInt64Def(Trim(Copy(Line, 7, MaxInt)), 0);
  if BTime > 0 then
    Result := TTimeZone.Local.ToLocalTime(UnixToDateTime(BTime + Ticks div ClkTck));
end;

{ memory allocated via malloc (the Delphi memory manager on Linux works on top of it) }
function MallocAllocated: string;
var
  F2: TMallInfo2Func;
  F1: TMallInfoFunc;
  M2: TMallInfo2;
  M1: TMallInfo;
begin
  // via dlsym: mallinfo2 exists only in glibc >= 2.33, a direct import would prevent start on older ones
  F2 := TMallInfo2Func(c_dlsym(nil, 'mallinfo2'));
  if Assigned(F2) then
  begin
    M2 := F2();
    Exit(FmtBytes(UInt64(M2.uordblks) + UInt64(M2.hblkhd)));
  end;
  F1 := TMallInfoFunc(c_dlsym(nil, 'mallinfo'));
  if Assigned(F1) then
  begin
    M1 := F1();
    Exit(FmtBytes(UInt64(Cardinal(M1.uordblks)) + UInt64(Cardinal(M1.hblkhd))) + ' (32-bit counters)');
  end;
  Result := 'n/a';
end;

function ApplicationSection: string;
var
  Status: string;
  F: TArray<string>;
  i: Integer;
  Params, CpuTime, Prio: string;
begin
  Status := ReadProcFile('/proc/self/status');
  F := StatFields(ReadProcFile('/proc/self/stat'));
  CpuTime := ''; Prio := '';
  if Length(F) > 16 then
  begin
    CpuTime := Format('user %.2f s, system %.2f s',
      [StrToInt64Def(F[11], 0) / ClkTck, StrToInt64Def(F[12], 0) / ClkTck], TFormatSettings.Invariant);
    Prio := 'nice ' + F[16];
  end;
  Params := '';
  for i := 1 to ParamCount do Params := Params + ' ' + ParamStr(i);

  Result :=
    Section('Application') +
    Item('1.1', 'Start Date', SafeValue('Start Date',
      function: string
      begin
        if ProcessStart > 0 then Result := FmtDate(ProcessStart) else Result := '?';
      end)) +
    Item('1.2', 'Name/Description', ExtractFileName(ExeFile)) +
    Item('1.3', 'Version Number', PrgVersion) +
    Item('1.4', 'Parameters', Trim(Params)) +
    Item('1.5', 'Compilation Date', BUILD_DATE) +
    Item('1.6', 'Up Time', IfThen(ProcessStart > 0,
      FmtDuration(SecondsBetween(Now, ProcessStart)), '?')) +
    Item('1.7', 'Elevated', IfThen(c_geteuid = 0, '1', '0')) +
    Item('1.8', 'Path', ExeFile) +
    Item('1.9', 'Allocated', SafeValue('Allocated', MallocAllocated)) +
    Item('1.10', 'RAM', FmtBytes(KbToBytes(ProcValue(Status, 'VmRSS'))) +
      '; Max: ' + FmtBytes(KbToBytes(ProcValue(Status, 'VmHWM')))) +
    Item('1.11', 'Private', FmtBytes(KbToBytes(ProcValue(Status, 'RssAnon')))) +
    Item('1.12', 'Virtual', FmtBytes(KbToBytes(ProcValue(Status, 'VmSize'))) +
      '; Max: ' + FmtBytes(KbToBytes(ProcValue(Status, 'VmPeak')))) +
    Item('1.13', 'Handles', IntToStr(CountFiles('/proc/self/fd/*'))) +
    Item('1.14', 'Threads', ProcValue(Status, 'Threads')) +
    Item('1.15', 'CPU Time', CpuTime) +
    Item('1.16', 'Priority', Prio);
end;

{ ==================================================================== 3 User }

const
  CapNames: array[0..40] of string = ('CHOWN', 'DAC_OVERRIDE', 'DAC_READ_SEARCH', 'FOWNER',
    'FSETID', 'KILL', 'SETGID', 'SETUID', 'SETPCAP', 'LINUX_IMMUTABLE', 'NET_BIND_SERVICE',
    'NET_BROADCAST', 'NET_ADMIN', 'NET_RAW', 'IPC_LOCK', 'IPC_OWNER', 'SYS_MODULE', 'SYS_RAWIO',
    'SYS_CHROOT', 'SYS_PTRACE', 'SYS_PACCT', 'SYS_ADMIN', 'SYS_BOOT', 'SYS_NICE', 'SYS_RESOURCE',
    'SYS_TIME', 'SYS_TTY_CONFIG', 'MKNOD', 'LEASE', 'AUDIT_WRITE', 'AUDIT_CONTROL', 'SETFCAP',
    'MAC_OVERRIDE', 'MAC_ADMIN', 'SYSLOG', 'WAKE_ALARM', 'BLOCK_SUSPEND', 'AUDIT_READ', 'PERFMON',
    'BPF', 'CHECKPOINT_RESTORE');

function Capabilities(const Status: string): string;
var
  Eff: UInt64;
  i, Cnt: Integer;
begin
  Eff := StrToUInt64Def('$' + ProcValue(Status, 'CapEff'), 0);
  if Eff = 0 then Exit('none');
  Result := '';
  Cnt := 0;
  for i := 0 to High(CapNames) do
    if (Eff and (UInt64(1) shl i)) <> 0 then
    begin
      if Result <> '' then Result := Result + sLineBreak;
      Result := Result + 'CAP_' + CapNames[i] + ' - ON';
      Inc(Cnt);
    end;
  // almost everything is enabled (root / privileged container) - shorter to list the missing ones
  if Cnt > 30 then
  begin
    Result := '';
    for i := 0 to High(CapNames) do
      if (Eff and (UInt64(1) shl i)) = 0 then
        Result := Result + IfThen(Result <> '', ', ', '') + 'CAP_' + CapNames[i];
    if Result = '' then Result := 'ALL capabilities - ON'
    else Result := Format('%d capabilities - ON, except: %s', [Cnt, Result]);
  end;
end;

function GroupNames(const Status: string; out IsAdmin: Boolean): string;
var
  Gids, Line: string;
  Map: TDictionary<string, string>;
  F: TArray<string>;
  G, Name: string;
begin
  IsAdmin := False;
  Map := TDictionary<string, string>.Create;
  try
    for Line in ReadProcFile('/etc/group').Split([#10]) do
    begin
      F := Line.Split([':']);
      if Length(F) >= 3 then Map.AddOrSetValue(F[2], F[0]);
    end;
    Gids := ProcValue(Status, 'Groups');
    Result := '';
    for G in Gids.Split([' '], TStringSplitOptions.ExcludeEmpty) do
    begin
      if not Map.TryGetValue(G, Name) then Name := G;
      if MatchText(Name, ['sudo', 'wheel', 'admin', 'root']) then IsAdmin := True;
      Result := Result + IfThen(Result <> '', ', ', '') + Name;
    end;
  finally
    Map.Free;
  end;
end;

procedure LoadUserInfo;
var
  P: PPasswd;
  Status, Gecos: string;
  Admin: Boolean;
begin
  Status := ReadProcFile('/proc/self/status');
  P := c_getpwuid(c_geteuid);
  if (P <> nil) and (P.pw_name <> nil) then
    SInfo.UserId := UTF8ToString(P.pw_name) + ' (uid ' + IntToStr(c_geteuid) + ')'
  else
    SInfo.UserId := GetEnvironmentVariable('USER') + ' (uid ' + IntToStr(c_geteuid) + ')';
  Gecos := '';
  if (P <> nil) and (P.pw_gecos <> nil) then
  begin
    Gecos := UTF8ToString(P.pw_gecos);
    if Pos(',', Gecos) > 0 then Gecos := Copy(Gecos, 1, Pos(',', Gecos) - 1);
  end;
  SInfo.UserName := Gecos;
  SInfo.UserGroups := GroupNames(Status, Admin);
  SInfo.UserCaps := Capabilities(Status);
  if c_geteuid = 0 then SInfo.UserAdmin := 'root'
  else if Admin then SInfo.UserAdmin := 'sudo group member (not elevated)'
  else SInfo.UserAdmin := 'limited';
end;

function UserSection: string;
begin
  Result :=
    Section('User') +
    Item('3.1', 'ID', SInfo.UserId) +
    Item('3.2', 'Name', SInfo.UserName) +
    Item('3.4', 'Groups', SInfo.UserGroups) +
    Item('3.5', 'Privileges', SInfo.UserCaps) +
    Item('3.6', 'Admin', SInfo.UserAdmin);
end;

{ ========================================================= 4 Active Controls }

function ActiveControlsSection: string;
var
  Line: string;
  F: TArray<string>;
begin
  Result := '';
  if not Assigned(ActiveControlsProc) then Exit;
  Result := Section('Active Controls');
  if TThread.CurrentThread.ThreadID <> MainThreadID then
    Exit(Result + Item('4.0', 'Note', 'exception is not in the main thread, UI is not queried'));
  for Line in ActiveControlsProc().Split([sLineBreak]) do
  begin
    F := Line.Split(['|'], 3);
    if Length(F) = 3 then Result := Result + Item(F[0], F[1], F[2])
    else if Line <> '' then Result := Result + '  ' + Line + sLineBreak;
  end;
end;

{ ================================================================ 5 Computer }

function VideoCards: string;
const
  Vendors: array[0..7] of array[0..1] of string = (('8086', 'Intel'), ('10DE', 'NVIDIA'),
    ('1002', 'AMD'), ('15AD', 'VMware'), ('1234', 'QEMU/Bochs'), ('1414', 'Microsoft Hyper-V'),
    ('1AF4', 'VirtIO'), ('1A03', 'ASPEED'));
var
  Card, UEvent, PciId, Vendor, Drv, Mem, Nv: string;
  i: Integer;
begin
  Result := '';
  for Card in ListDir('/sys/class/drm/card*') do
  begin
    if Pos('-', Card) > 0 then Continue; // card0-HDMI-A-1 are connectors
    UEvent := ReadProcFile('/sys/class/drm/' + Card + '/device/uevent');
    PciId := UpperCase(ProcValue(UEvent, 'PCI_ID', '='));
    Drv := ProcValue(UEvent, 'DRIVER', '=');
    Vendor := '';
    for i := 0 to High(Vendors) do
      if PciId.StartsWith(Vendors[i][0]) then Vendor := Vendors[i][1];
    Mem := ReadLine1('/sys/class/drm/' + Card + '/device/mem_info_vram_total'); // amdgpu
    if Mem <> '' then Mem := ', VRAM ' + FmtBytes(StrToUInt64Def(Mem, 0));
    if Result <> '' then Result := Result + sLineBreak;
    Result := Result + Format('%s: %s [%s] (driver %s%s)', [Card, Vendor, PciId, Drv, Mem]);
  end;
  Nv := ReadLine1('/proc/driver/nvidia/version');
  if Nv <> '' then Result := Result + IfThen(Result <> '', sLineBreak, '') + Nv;
  if Result = '' then Result := 'n/a';
end;

function DisplayModes: string;
var
  Conn, Status, Mode: string;
begin
  Result := '';
  for Conn in ListDir('/sys/class/drm/card*-*') do
  begin
    Status := ReadLine1('/sys/class/drm/' + Conn + '/status');
    if Status <> 'connected' then Continue;
    Mode := ReadLine1('/sys/class/drm/' + Conn + '/modes'); // first line is the current/preferred mode
    if Result <> '' then Result := Result + ' | ';
    Result := Result + Conn + ': ' + Mode;
  end;
  if GetEnvironmentVariable('WAYLAND_DISPLAY') <> '' then
    Result := Result + IfThen(Result <> '', '; ', '') + 'Wayland ' + GetEnvironmentVariable('WAYLAND_DISPLAY');
  if GetEnvironmentVariable('DISPLAY') <> '' then
    Result := Result + IfThen(Result <> '', '; ', '') + 'X11 DISPLAY=' + GetEnvironmentVariable('DISPLAY');
  if Result = '' then Result := 'no display (headless)';
end;

function DisplayDpi: string;
begin
  Result := '';
  if GetEnvironmentVariable('GDK_SCALE') <> '' then Result := 'GDK_SCALE=' + GetEnvironmentVariable('GDK_SCALE');
  if GetEnvironmentVariable('QT_SCALE_FACTOR') <> '' then
    Result := Result + IfThen(Result <> '', ', ', '') + 'QT_SCALE_FACTOR=' + GetEnvironmentVariable('QT_SCALE_FACTOR');
  if Result = '' then Result := 'n/a';
end;

function DefaultPrinter: string;
var
  F: string;
  Files: TArray<string>;
begin
  Result := GetEnvironmentVariable('PRINTER');
  if Result <> '' then Exit;
  Files := [GetEnvironmentVariable('HOME') + '/.cups/lpoptions', '/etc/cups/lpoptions'];
  for F in Files do
  begin
    Result := ProcValue(ReadProcFile(F), 'Default', ' ');
    if Result <> '' then Exit(Result + ' (CUPS default)');
  end;
  if FileExists('/run/cups/cups.sock') then Result := 'CUPS running, no default printer'
  else Result := 'n/a (CUPS not running)';
end;

function VirtualMachine: string;
var CpuFlags, Product, Vendor: string;
begin
  Result := '';
  CpuFlags := ProcValue(ReadProcFile('/proc/cpuinfo'), 'flags');
  Product := ReadLine1('/sys/class/dmi/id/product_name');
  Vendor := ReadLine1('/sys/class/dmi/id/sys_vendor');
  if Pos(' hypervisor', ' ' + CpuFlags + ' ') > 0 then Result := 'yes';
  if (Vendor <> '') or (Product <> '') then
    Result := Result + IfThen(Result <> '', ': ', '') + Trim(Vendor + ' ' + Product);
  if FileExists('/.dockerenv') or (Pos('docker', ReadProcFile('/proc/1/cgroup')) > 0) then
    Result := Result + IfThen(Result <> '', '; ', '') + 'container (docker)'
  else if FileExists('/run/.containerenv') then
    Result := Result + IfThen(Result <> '', '; ', '') + 'container (podman)';
  if Result = '' then Result := 'no';
end;

function DiskInfo(const Path: string; out Total, Free: UInt64): Boolean;
var V: TStatVfs; S: UTF8String;
begin
  FillChar(V, SizeOf(V), 0);
  S := UTF8String(Path);
  Result := c_statvfs(PAnsiChar(S), V) = 0;
  Total := V.f_blocks * V.f_frsize;
  Free := V.f_bavail * V.f_frsize;
end;

procedure LoadComputerInfo;
var CpuInfo: string;
begin
  CpuInfo := ReadProcFile('/proc/cpuinfo');
  SInfo.Host := ReadLine1('/proc/sys/kernel/hostname');
  SInfo.Cpu := ProcValue(CpuInfo, 'model name') + Format(' (%d logical CPUs)', [TThread.ProcessorCount]);
  SInfo.TotalMem := FmtBytes(KbToBytes(ProcValue(ReadProcFile('/proc/meminfo'), 'MemTotal')));
  SInfo.Display := SafeValue('Display Mode', DisplayModes);
  SInfo.Dpi := DisplayDpi;
  SInfo.Video := SafeValue('Video Card', VideoCards);
  SInfo.Printer := SafeValue('Printer', DefaultPrinter);
  SInfo.VM := SafeValue('Virtual Machine', VirtualMachine);
end;

function ComputerSection: string;
var
  MemInfo, Up: string;
  DTotal, DFree: UInt64;
  HasDisk: Boolean;
begin
  MemInfo := ReadProcFile('/proc/meminfo');
  HasDisk := DiskInfo(LogDir, DTotal, DFree);
  Up := ReadProcFile('/proc/uptime');
  Up := FmtDuration(Trunc(StrToFloatDef(Copy(Up, 1, Pos(' ', Up) - 1), 0, TFormatSettings.Invariant)));
  Result :=
    Section('Computer') +
    Item('5.1', 'Name', SInfo.Host) +
    Item('5.2', 'Total Memory', SInfo.TotalMem) +
    Item('5.3', 'Free Memory', FmtBytes(KbToBytes(ProcValue(MemInfo, 'MemAvailable')))) +
    Item('5.4', 'Total Disk', IfThen(HasDisk, FmtBytes(DTotal) + ' (' + LogDir + ')', 'n/a')) +
    Item('5.5', 'Free Disk', IfThen(HasDisk, FmtBytes(DFree), 'n/a')) +
    Item('5.6', 'System Up Time', Up) +
    Item('5.7', 'Processor', SInfo.Cpu) +
    Item('5.8', 'Display Mode', SInfo.Display) +
    Item('5.9', 'Display DPI', SInfo.Dpi) +
    Item('5.10', 'Video Card', SInfo.Video) +
    Item('5.11', 'Printer', SInfo.Printer) +
    Item('5.12', 'Virtual Machine', SInfo.VM) +
    Item('5.13', 'Load Average', ReadLine1('/proc/loadavg')) +
    Item('5.14', 'Swap', FmtBytes(KbToBytes(ProcValue(MemInfo, 'SwapFree'))) + ' free of ' +
      FmtBytes(KbToBytes(ProcValue(MemInfo, 'SwapTotal'))));
end;

{ ======================================================== 6 Operating System }

procedure LoadOsInfo;
var
  Rel, Lang, Tz: string;
  P: Integer;
begin
  Rel := ReadProcFile('/etc/os-release');
  SInfo.OsType := StringReplace(ProcValue(Rel, 'PRETTY_NAME', '='), '"', '', [rfReplaceAll]);
  if SInfo.OsType = '' then SInfo.OsType := 'Linux';
  SInfo.OsBuild := ReadLine1('/proc/sys/kernel/osrelease') + ' (' + ReadLine1('/proc/sys/kernel/ostype') + ')';
  SInfo.OsUpdate := ReadLine1('/proc/sys/kernel/version');
  Lang := GetEnvironmentVariable('LC_ALL');
  if Lang = '' then Lang := GetEnvironmentVariable('LANG');
  SInfo.Lang := IfThen(Lang <> '', Lang, 'not set (C/POSIX)');
  P := Pos('.', Lang);
  if P > 0 then SInfo.Charset := Copy(Lang, P + 1, MaxInt) else SInfo.Charset := 'n/a';
  Tz := GetEnvironmentVariable('TZ');
  if Tz = '' then Tz := ReadLine1('/etc/timezone');
  if Tz = '' then
  begin
    Tz := ReadLinkStr('/etc/localtime');
    P := Pos('zoneinfo/', Tz);
    if P > 0 then Tz := Copy(Tz, P + 9, MaxInt);
  end;
  SInfo.TimeZone := Tz + ' (UTC' + IfThen(TTimeZone.Local.UtcOffset.Ticks < 0, '-', '+') +
    Format('%.2d:%.2d)', [Abs(TTimeZone.Local.UtcOffset.Hours), Abs(TTimeZone.Local.UtcOffset.Minutes)]);
  SInfo.Glibc := UTF8ToString(c_gnu_get_libc_version);
  SInfo.Desktop := Trim(GetEnvironmentVariable('XDG_CURRENT_DESKTOP') + ' ' +
    GetEnvironmentVariable('XDG_SESSION_TYPE'));
  if SInfo.Desktop = '' then SInfo.Desktop := 'none';
end;

function OsSection: string;
begin
  Result :=
    Section('Operating System') +
    Item('6.1', 'Type', SInfo.OsType) +
    Item('6.2', 'Build #', SInfo.OsBuild) +
    Item('6.3', 'Update', SInfo.OsUpdate) +
    Item('6.4', 'Language', SInfo.Lang) +
    Item('6.5', 'Charset', SInfo.Charset) +
    Item('6.6', 'Time Zone', SInfo.TimeZone) +
    Item('6.7', 'glibc', SInfo.Glibc) +
    Item('6.8', 'Desktop', SInfo.Desktop);
end;

{ ================================================================= 7 Network }

function FmtIp4(B0, B1, B2, B3: Byte): string;
begin
  Result := Format('%.3d.%.3d.%.3d.%.3d', [B0, B1, B2, B3]);
end;

function FmtIp4Str(const S: string): string;
var F: TArray<string>;
begin
  F := S.Split(['.']);
  if Length(F) = 4 then
    Result := FmtIp4(StrToIntDef(F[0], 0), StrToIntDef(F[1], 0), StrToIntDef(F[2], 0), StrToIntDef(F[3], 0))
  else
    Result := S;
end;

{ IPv6 in compressed form (the longest run of zero groups -> ::) }
function FmtIp6(const W: array of Word): string;
var
  i, BestStart, BestLen, CurStart, CurLen: Integer;
begin
  BestStart := -1; BestLen := 0; CurStart := -1; CurLen := 0;
  for i := 0 to 7 do
    if W[i] = 0 then
    begin
      if CurStart < 0 then begin CurStart := i; CurLen := 0; end;
      Inc(CurLen);
      if CurLen > BestLen then begin BestStart := CurStart; BestLen := CurLen; end;
    end
    else
      CurStart := -1;
  if BestLen < 2 then BestStart := -1;
  Result := '';
  i := 0;
  while i <= 7 do
  begin
    if i = BestStart then
    begin
      Result := Result + '::';
      Inc(i, BestLen);
      Continue;
    end;
    if (Result <> '') and not Result.EndsWith(':') then Result := Result + ':';
    Result := Result + LowerCase(IntToHex(W[i], 1));
    Inc(i);
  end;
end;

{ address from sockaddr; for link-local IPv6 %interface_index is appended, as in Windows }
function SockAddrToStr(P: PByte; Family: Word; IfIndex: Integer): string;
var
  W: array[0..7] of Word;
  i: Integer;
begin
  if Family = AF_INET then
    Exit(FmtIp4(P[4], P[5], P[6], P[7]));
  for i := 0 to 7 do W[i] := P[8 + i * 2] shl 8 or P[9 + i * 2];
  Result := FmtIp6(W);
  if ((W[0] and $FFC0) = $FE80) and (IfIndex > 0) then
    Result := Result + '%' + IntToStr(IfIndex);
end;

function PrefixLen(P: PByte; Family: Word): Integer;
var i, Ofs, Len, b: Integer;
begin
  Result := 0;
  if Family = AF_INET then begin Ofs := 4; Len := 4; end else begin Ofs := 8; Len := 16; end;
  for i := 0 to Len - 1 do
    for b := 7 downto 0 do
      if (P[Ofs + i] and (1 shl b)) <> 0 then Inc(Result);
end;

{ default gateways: 'iface' -> IPv4, 'iface/6' -> IPv6 }
procedure LoadGateways(Gw: TDictionary<string, string>);
var
  Line: string;
  F: TArray<string>;
  G: Cardinal;
  W: array[0..7] of Word;
  i: Integer;
begin
  for Line in ReadProcFile('/proc/net/route').Split([#10]) do
  begin
    F := Line.Split([#9]);
    if (Length(F) > 3) and (F[1] = '00000000') and (F[2] <> '00000000') and not Gw.ContainsKey(F[0]) then
    begin
      G := StrToUIntDef('$' + F[2], 0);
      Gw.Add(F[0], FmtIp4(G and $FF, (G shr 8) and $FF, (G shr 16) and $FF, G shr 24));
    end;
  end;
  // IPv6: dest(32) plen src(32) splen nexthop(32) metric ref use flags iface
  for Line in ReadProcFile('/proc/net/ipv6_route').Split([#10]) do
  begin
    F := Line.Split([' '], TStringSplitOptions.ExcludeEmpty);
    if (Length(F) >= 10) and (F[0] = StringOfChar('0', 32)) and (F[1] = '00') and
       (F[4] <> StringOfChar('0', 32)) and not Gw.ContainsKey(F[9] + '/6') then
    begin
      for i := 0 to 7 do W[i] := StrToIntDef('$' + Copy(F[4], i * 4 + 1, 4), 0);
      Gw.Add(F[9] + '/6', FmtIp6(W));
    end;
  end;
end;

{ DNS: per interface first (systemd-resolved), otherwise global ones from resolv.conf }
function DnsForLink(IfIndex: Integer; const Global: TArray<string>): TArray<string>;
var
  Line: string;
  S: string;
begin
  Result := nil;
  for Line in ReadProcFile('/run/systemd/resolve/netif/' + IntToStr(IfIndex)).Split([#10]) do
    if Line.StartsWith('SERVERS=') then
      for S in Copy(Line, 9, MaxInt).Split([' '], TStringSplitOptions.ExcludeEmpty) do
        Result := Result + [S];
  if Result = nil then Result := Global;
end;

function GlobalDns: TArray<string>;
var Line, Txt, S: string;
begin
  Result := nil;
  Txt := ReadProcFile('/etc/resolv.conf');
  // systemd-resolved: resolv.conf contains only the 127.0.0.53 stub
  if (Pos('127.0.0.53', Txt) > 0) and FileExists('/run/systemd/resolve/resolv.conf') then
    Txt := ReadProcFile('/run/systemd/resolve/resolv.conf');
  for Line in Txt.Split([#10]) do
    if Line.StartsWith('nameserver') then
    begin
      S := Trim(Copy(Line, 11, MaxInt));
      if S <> '127.0.0.53' then Result := Result + [S];
    end;
end;

function DnsN(const Servers: TArray<string>; V6: Boolean; N: Integer): string;
var S: string; K: Integer;
begin
  K := 0;
  for S in Servers do
    if (Pos(':', S) > 0) = V6 then
    begin
      Inc(K);
      if K = N then
      begin
        if V6 then Exit(S) else Exit(FmtIp4Str(S));
      end;
    end;
  if V6 then Result := '' else Result := FmtIp4(0, 0, 0, 0);
end;

{ DHCP: look for a lease file of networkd / NetworkManager / dhclient / dhcpcd }
function DhcpState(const Name: string; IfIndex: Integer): string;

  function AnyFile(const Mask: string): Boolean;
  begin
    Result := Length(ListDir(Mask)) > 0;
  end;

begin
  if FileExists('/run/systemd/netif/leases/' + IntToStr(IfIndex)) or
     AnyFile('/var/lib/NetworkManager/*' + Name + '*.lease') or
     AnyFile('/var/lib/dhcp/*' + Name + '*.lease*') or
     AnyFile('/var/lib/dhclient/*' + Name + '*.lease*') or
     AnyFile('/var/lib/dhcpcd/' + Name + '*.lease*') or
     AnyFile('/run/dhclient*' + Name + '*') then
    Result := 'ON'
  else
    Result := 'OFF';
end;

function IfaceDescription(const Name: string; out Mac: string): string;
var
  Base, UEvent, DevType, Drv, PciId, Kind, Oper, Carrier, Ssid: string;
begin
  Base := '/sys/class/net/' + Name;
  Mac := ReadLine1(Base + '/address');
  UEvent := ReadProcFile(Base + '/device/uevent');
  Drv := ProcValue(UEvent, 'DRIVER', '=');
  PciId := UpperCase(ProcValue(UEvent, 'PCI_ID', '='));
  DevType := ProcValue(ReadProcFile(Base + '/uevent'), 'DEVTYPE', '=');
  if DirectoryExists(Base + '/wireless') or (DevType = 'wlan') then Kind := 'IEEE 802.11'
  else if DevType <> '' then Kind := DevType                    // bridge, vlan, wireguard, ...
  else if not DirectoryExists(Base + '/device') then Kind := 'Virtual'
  else Kind := 'Ethernet';
  Oper := ReadLine1(Base + '/operstate');
  Carrier := ReadLine1(Base + '/carrier');
  Result := Name + ': ' + Kind;
  if Drv <> '' then Result := Result + ' (' + Drv + IfThen(PciId <> '', ' ' + PciId, '') + ')';
  Ssid := ReadLine1(Base + '/ifalias');
  if Ssid <> '' then Result := Result + ' ' + Ssid;
  if (Oper = 'down') or (Carrier = '0') then Result := '[UNPLGGD] ' + Result
  else if Oper = 'up' then
  begin
    Ssid := ReadLine1(Base + '/speed');
    if (Ssid <> '') and (Ssid <> '-1') then Result := Result + ', ' + Ssid + ' Mb/s';
  end;
end;

type
  TNetCol = record
    Ip, Mask, Gw, Dns1, Dns2: string;
  end;
  TNetAdapter = record
    Name: string;
    IfIndex: Integer;
    Cols: TArray<TNetCol>;
    Dhcp, Descr, Mac: string;
  end;

function NetworkSection: string;
type
  TRowKind = (rkIp, rkMask, rkGw, rkDns1, rkDns2);
var
  Ad: TArray<TNetAdapter>;
  Names: TArray<string>;
  Gw: TDictionary<string, string>;
  Glob, Dns: TArray<string>;
  Ifa, P: PIfAddrs;
  Fam: Word;
  i, j, k, A: Integer;
  C: TNetCol;
  V6: Boolean;
  ColW: TArray<TArray<Integer>>;
  AdW: TArray<Integer>;
  V4Cols, V6Cols: TArray<TNetCol>;
  RK: TRowKind;

  function ColVal(const X: TNetCol; K: TRowKind): string;
  begin
    case K of
      rkIp:   Result := X.Ip;
      rkMask: Result := X.Mask;
      rkGw:   Result := X.Gw;
      rkDns1: Result := X.Dns1;
    else      Result := X.Dns2;
    end;
  end;

  function FindAdapter(const N: string): Integer;
  var q: Integer;
  begin
    for q := 0 to High(Ad) do
      if Ad[q].Name = N then Exit(q);
    Result := -1;
  end;

  { line "7.x Label : a - b - c", values aligned by columns }
  function PerColumnLine(const Num, Lbl: string; K: TRowKind): string;
  var q, r: Integer; S: string;
  begin
    S := '';
    for q := 0 to High(Ad) do
      for r := 0 to High(Ad[q].Cols) do
      begin
        if S <> '' then S := S + ' - ';
        S := S + ColVal(Ad[q].Cols[r], K).PadRight(ColW[q][r]);
      end;
    Result := Format('  %-4s %-11s: %s', [Num, Lbl, TrimRight(S)]) + sLineBreak;
  end;

  { line with one value per adapter (spanning all of its columns) }
  function PerAdapterLine(const Num, Lbl: string; Field: Integer): string;
  var q: Integer; S, V: string;
  begin
    S := '';
    for q := 0 to High(Ad) do
    begin
      case Field of
        0: V := Ad[q].Dhcp;
        1: V := Ad[q].Descr;
      else V := Ad[q].Mac;
      end;
      if S <> '' then S := S + ' - ';
      S := S + V.PadRight(AdW[q]);
    end;
    Result := Format('  %-4s %-11s: %s', [Num, Lbl, TrimRight(S)]) + sLineBreak;
  end;

begin
  // 1. all interfaces except lo, ordered by ifindex
  Ad := nil;
  Names := ListDir('/sys/class/net/*');
  for i := 0 to High(Names) do
  begin
    if Names[i] = 'lo' then Continue;
    SetLength(Ad, Length(Ad) + 1);
    Ad[High(Ad)].Name := Names[i];
    Ad[High(Ad)].IfIndex := StrToIntDef(ReadLine1('/sys/class/net/' + Names[i] + '/ifindex'), 0);
  end;
  TArray.Sort<TNetAdapter>(Ad, TComparer<TNetAdapter>.Construct(
    function(const L, R: TNetAdapter): Integer
    begin
      Result := CompareValue(L.IfIndex, R.IfIndex);
    end));

  Gw := TDictionary<string, string>.Create;
  try
    LoadGateways(Gw);
    Glob := GlobalDns;

    for A := 0 to High(Ad) do
    begin
      V4Cols := nil; V6Cols := nil;
      Dns := DnsForLink(Ad[A].IfIndex, Glob);
      if c_getifaddrs(Ifa) = 0 then
      try
        P := Ifa;
        while P <> nil do
        begin
          if (P.ifa_addr <> nil) and (UTF8ToString(P.ifa_name) = Ad[A].Name) then
          begin
            Fam := PWord(P.ifa_addr)^;
            if (Fam = AF_INET) or (Fam = AF_INET6) then
            begin
              V6 := Fam = AF_INET6;
              C := Default(TNetCol);
              C.Ip := SockAddrToStr(P.ifa_addr, Fam, Ad[A].IfIndex);
              if P.ifa_netmask <> nil then
              begin
                if V6 then C.Mask := '/' + IntToStr(PrefixLen(P.ifa_netmask, Fam))
                else C.Mask := SockAddrToStr(P.ifa_netmask, Fam, 0);
              end;
              if V6 then
              begin
                if not Gw.TryGetValue(Ad[A].Name + '/6', C.Gw) then C.Gw := '';
              end
              else if not Gw.TryGetValue(Ad[A].Name, C.Gw) then C.Gw := FmtIp4(0, 0, 0, 0);
              C.Dns1 := DnsN(Dns, V6, 1);
              C.Dns2 := DnsN(Dns, V6, 2);
              if V6 then V6Cols := V6Cols + [C] else V4Cols := V4Cols + [C];
            end;
          end;
          P := P.ifa_next;
        end;
      finally
        c_freeifaddrs(Ifa);
      end;
      Ad[A].Cols := V6Cols + V4Cols;
      if Length(Ad[A].Cols) = 0 then
      begin
        // interface without addresses (disconnected) - shown anyway
        C := Default(TNetCol);
        Ad[A].Cols := [C];
      end;
      Ad[A].Dhcp := DhcpState(Ad[A].Name, Ad[A].IfIndex);
      Ad[A].Descr := IfaceDescription(Ad[A].Name, Ad[A].Mac);
    end;
  finally
    Gw.Free;
  end;

  // 3. column widths: by the longest value in the column; adapter width = sum of its columns,
  //    the last column is widened if needed to fit DHCP/Description/MAC
  SetLength(ColW, Length(Ad));
  SetLength(AdW, Length(Ad));
  for i := 0 to High(Ad) do
  begin
    SetLength(ColW[i], Length(Ad[i].Cols));
    for j := 0 to High(Ad[i].Cols) do
    begin
      ColW[i][j] := 0;
      for RK := Low(TRowKind) to High(TRowKind) do
        ColW[i][j] := Max(ColW[i][j], Length(ColVal(Ad[i].Cols[j], RK)));
    end;
    AdW[i] := 0;
    for j := 0 to High(ColW[i]) do Inc(AdW[i], ColW[i][j]);
    Inc(AdW[i], 3 * (Length(ColW[i]) - 1));
    k := Max(Length(Ad[i].Descr), Max(Length(Ad[i].Dhcp), Length(Ad[i].Mac)));
    if k > AdW[i] then
    begin
      Inc(ColW[i][High(ColW[i])], k - AdW[i]);
      AdW[i] := k;
    end;
  end;

  Result :=
    Section('Network') +
    PerColumnLine('7.1', 'IP Address', rkIp) +
    PerColumnLine('7.2', 'Submask', rkMask) +
    PerColumnLine('7.3', 'Gateway', rkGw) +
    PerColumnLine('7.4', 'DNS 1', rkDns1) +
    PerColumnLine('7.5', 'DNS 2', rkDns2) +
    PerAdapterLine('7.6', 'DHCP', 0) +
    PerAdapterLine('7.7', 'Description', 1) +
    PerAdapterLine('7.8', 'MAC', 2);
end;

{ ================================================================ Call stack }

function ThreadNameOf(Tid: Int64): string;
begin
  Result := ReadLine1(Format('/proc/self/task/%d/comm', [Tid]));
end;

function ExceptionThreadHeader: TArray<string>;
var
  Tid: Int64;
  Cls, Prio: string;
  F: TArray<string>;
begin
  Tid := GetTid;
  Cls := SafeValue('TThread.CurrentThread', function: string
    begin
      Result := TThread.CurrentThread.ClassName;
    end);
  F := StatFields(ReadProcFile(Format('/proc/self/task/%d/stat', [Tid])));
  if Length(F) > 16 then Prio := F[16] else Prio := '?';
  Result := [
    Format('*Exception Thread: ID=%d; Parent=%d; Priority=%s', [Tid, c_getpid, Prio]),
    Format('Class=%s; Name=%s; Main=%s', [Cls, ThreadNameOf(Tid),
      IfThen(TThread.CurrentThread.ThreadID = MainThreadID, 'Yes', 'No')])];
end;

function StackTable(const Frames: array of Pointer; ExactFirst: Boolean;
  out Infos: TArray<TDwarfFrameInfo>): string;
var
  Rows: TArray<TArray<string>>;
  i: Integer;
  U, C, P, L: string;
begin
  SetLength(Infos, Length(Frames));
  SetLength(Rows, Length(Frames));
  for i := 0 to High(Frames) do
  begin
    // the first frame after SignalConverter is the exact faulting PC, not a return address
    DwarfResolveFrame(Frames[i], not (ExactFirst and (i = 0)), Infos[i]);
    DwarfSplitName(Infos[i].FuncName, Infos[i].FileName, U, C, P);
    if Infos[i].Error <> '' then P := P + ' <error: ' + Infos[i].Error + '>';
    L := '';
    if Infos[i].Line > 0 then
    begin
      L := IntToStr(Infos[i].Line);
      if Infos[i].FuncLine > 0 then L := L + '[' + IntToStr(Infos[i].Line - Infos[i].FuncLine) + ']';
    end;
    Rows[i] := [Hex16(UInt64(NativeUInt(Frames[i]))), Infos[i].ModuleName,
      Hex16(Infos[i].Offset), Infos[i].FileName, U, C, P, L];
  end;
  Result := FormatTable(['Address', 'Module', 'Offset', 'Source', 'Unit', 'Class',
    'Procedure/Method', 'Line'], Rows, ExceptionThreadHeader);
end;

{ other threads: their stacks cannot be captured on Linux without signals, show their state }
function ThreadsTable: string;
const
  States = 'R=running S=sleeping D=disk wait T=stopped Z=zombie';
var
  Tids: TArray<string>;
  T, State, Wchan: string;
  F: TArray<string>;
  Rows: TArray<TArray<string>>;
  Cur: Int64;
  Hz: Int64;
begin
  Cur := GetTid;
  Hz := ClkTck;
  Tids := ListDir('/proc/self/task/*');
  TArray.Sort<string>(Tids, TComparer<string>.Construct(
    function(const L, R: string): Integer
    begin
      Result := CompareValue(StrToInt64Def(L, 0), StrToInt64Def(R, 0));
    end));
  Rows := nil;
  for T in Tids do
  begin
    F := StatFields(ReadProcFile('/proc/self/task/' + T + '/stat'));
    if Length(F) < 17 then Continue;
    State := F[0];
    Wchan := ReadLine1('/proc/self/task/' + T + '/wchan');
    if (Wchan = '0') or (State = 'R') then Wchan := '';
    SetLength(Rows, Length(Rows) + 1);
    Rows[High(Rows)] := [IfThen(StrToInt64Def(T, 0) = Cur, '*' + T, T),
      ReadLine1('/proc/self/task/' + T + '/comm'),
      State, F[16],
      Format('%.2f', [(StrToInt64Def(F[11], 0) + StrToInt64Def(F[12], 0)) / Hz], TFormatSettings.Invariant),
      Wchan];
  end;
  Result := sLineBreak + 'Running Threads (' + States + '):' + sLineBreak +
    FormatTable(['ID', 'Name', 'State', 'Priority', 'CPU, s', 'Waiting in'], Rows);
end;

function ExceptionId(const ClassName: string; const Infos: TArray<TDwarfFrameInfo>): string;
var
  H: Cardinal;
  i, k: Integer;
  S: string;
begin
  H := 2166136261;
  S := ClassName;
  for i := 0 to Min(High(Infos), 9) do
    S := S + '|' + Infos[i].ModuleName + ':' + IntToHex(Int64(Infos[i].Offset), 1);
  for k := 1 to Length(S) do
  begin
    H := H xor Ord(S[k]);
    H := H * 16777619;
  end;
  Result := IntToHex(H, 8);
end;

{ =================================================================== Modules }

type
  TBuildIdCollector = record
    Ids: TDictionary<string, string>;
  end;
  PBuildIdCollector = ^TBuildIdCollector;

function BuildIdCb(Info: Pdl_phdr_info; Size: NativeUInt; Data: Pointer): Integer; cdecl;
var
  Ph: PElf64Phdr;
  i: Integer;
  P, E: PByte;
  NameSz, DescSz, NType: Cardinal;
  Id, Key: string;
  k: Integer;
begin
  Result := 0;
  Ph := Info.dlpi_phdr;
  for i := 0 to Integer(Info.dlpi_phnum) - 1 do
  begin
    if Ph[i].p_type <> PT_NOTE then Continue;
    P := PByte(NativeUInt(Info.dlpi_addr + Ph[i].p_vaddr));
    E := P + Ph[i].p_memsz;
    while P + 12 <= E do
    begin
      NameSz := PCardinal(P)^; DescSz := PCardinal(P + 4)^; NType := PCardinal(P + 8)^;
      Inc(P, 12);
      if (NType = NT_GNU_BUILD_ID) and (NameSz = 4) and (PCardinal(P)^ = $00554E47 {'GNU'#0}) then
      begin
        Id := '';
        for k := 0 to Integer(DescSz) - 1 do
          Id := Id + LowerCase(IntToHex((P + ((NameSz + 3) and not 3))[k], 2));
        if (Info.dlpi_name = nil) or (Info.dlpi_name^ = #0) then Key := ExeFile
        else Key := UTF8ToString(Info.dlpi_name);
        PBuildIdCollector(Data).Ids.AddOrSetValue(Key, Id);
        Break;
      end;
      Inc(P, ((NameSz + 3) and not 3) + ((DescSz + 3) and not 3));
    end;
  end;
end;

function SoVersion(const FileName: string): string;
var P: Integer;
begin
  P := Pos('.so.', FileName);
  if P > 0 then Result := Copy(FileName, P + 4, MaxInt) else Result := '';
end;

function ModulesSection: string;
type
  TMod = record Lo, Hi: UInt64; Path: string; end;
var
  Mods: TList<TMod>;
  Line, Path: string;
  F: TArray<string>;
  i, Dash, Sp: Integer;
  Lo, Hi: UInt64;
  M: TMod;
  Found: Boolean;
  SR: TSearchRec;
  Rows: TArray<TArray<string>>;
  Size, Modified, Ver, BId: string;
  Coll: TBuildIdCollector;
begin
  Coll.Ids := TDictionary<string, string>.Create;
  Mods := TList<TMod>.Create;
  try
    c_dl_iterate_phdr(BuildIdCb, @Coll);
    for Line in ReadProcFile('/proc/self/maps').Split([#10]) do
    begin
      Sp := Pos('/', Line);
      if Sp = 0 then Continue;
      Path := Copy(Line, Sp, MaxInt);
      if Path.EndsWith(' (deleted)') then Continue;
      F := Line.Split([' ']);
      Dash := Pos('-', F[0]);
      Lo := StrToUInt64Def('$' + Copy(F[0], 1, Dash - 1), 0);
      Hi := StrToUInt64Def('$' + Copy(F[0], Dash + 1, MaxInt), 0);
      Found := False;
      for i := 0 to Mods.Count - 1 do
        if Mods[i].Path = Path then
        begin
          M := Mods[i];
          if Lo < M.Lo then M.Lo := Lo;
          if Hi > M.Hi then M.Hi := Hi;
          Mods[i] := M;
          Found := True;
          Break;
        end;
      if not Found then
      begin
        M.Lo := Lo; M.Hi := Hi; M.Path := Path;
        Mods.Add(M);
      end;
    end;

    SetLength(Rows, Mods.Count);
    for i := 0 to Mods.Count - 1 do
    begin
      Size := ''; Modified := '';
      if FindFirst(Mods[i].Path, faAnyFile, SR) = 0 then
      begin
        Size := IntToStr(SR.Size);
        Modified := FormatDateTime('yyyy-mm-dd hh:nn:ss', SR.TimeStamp);
        FindClose(SR);
      end;
      if Mods[i].Path = ExeFile then Ver := PrgVersion else Ver := SoVersion(ExtractFileName(Mods[i].Path));
      if not Coll.Ids.TryGetValue(Mods[i].Path, BId) then BId := '';
      Rows[i] := [Hex16(Mods[i].Lo), ExtractFileName(Mods[i].Path), Ver, Size, Modified, BId,
        ExtractFilePath(Mods[i].Path)];
    end;
  finally
    Mods.Free;
    Coll.Ids.Free;
  end;
  Result := Section('Modules Information') +
    FormatTable(['Handle', 'Name', 'Version', 'Size', 'Modified', 'Build ID', 'Path'], Rows);
end;

{ =================================================================== Process }

function LimitValue(const Limits, Name: string): string;
var Line: string;
begin
  Result := '';
  for Line in Limits.Split([#10]) do
    if Line.StartsWith(Name) then
      Exit(string.Join(' ', Trim(Copy(Line, Length(Name) + 1, MaxInt)).Split([' '],
        TStringSplitOptions.ExcludeEmpty)) + ' (soft hard unit)');
end;

function ProcessSection: string;
var
  Limits, Cmd, Unit_: string;
  Line: string;
begin
  Limits := ReadProcFile('/proc/self/limits');
  Cmd := StringReplace(ReadProcFile('/proc/self/cmdline'), #0, ' ', [rfReplaceAll]);
  Unit_ := '';
  for Line in ReadProcFile('/proc/self/cgroup').Split([#10]) do
    if Line.StartsWith('0::') then Unit_ := Copy(Line, 4, MaxInt);
  Result :=
    Section('Process Information') +
    Item('9.1', 'PID / PPID', Format('%d / %d (%s)', [c_getpid, c_getppid,
      ReadLine1(Format('/proc/%d/comm', [c_getppid]))])) +
    Item('9.2', 'Command line', Trim(Cmd)) +
    Item('9.3', 'Working dir', GetCurrentDir) +
    Item('9.4', 'cgroup / unit', Unit_) +
    Item('9.5', 'Max open files', LimitValue(Limits, 'Max open files')) +
    Item('9.6', 'Max stack size', LimitValue(Limits, 'Max stack size')) +
    Item('9.7', 'Max core size', LimitValue(Limits, 'Max core file size'));
end;

{ ================================================================= Assembler }

{ /proc/self/maps line containing the address; empty - the address is not mapped }
function MapsLineOf(A: UInt64): string;
var
  Line: string;
  F: TArray<string>;
  Dash: Integer;
  Lo, Hi: UInt64;
begin
  Result := '';
  for Line in ReadProcFile('/proc/self/maps').Split([#10]) do
  begin
    F := Line.Split([' ']);
    if Length(F) < 2 then Continue;
    Dash := Pos('-', F[0]);
    Lo := StrToUInt64Def('$' + Copy(F[0], 1, Dash - 1), 0);
    Hi := StrToUInt64Def('$' + Copy(F[0], Dash + 1, MaxInt), 0);
    if (A >= Lo) and (A < Hi) then Exit(Line);
  end;
end;

function AssemblerSection(Addr: Pointer; const Info: TDwarfFrameInfo): string;
const
  Before = 32;
  Lines = 6;
var
  Start: UInt64;
  P: PByte;
  i, j: Integer;
  Hex, Asc, Region, RegionEnd: string;
begin
  Result := Section('Assembler Information');
  if Addr = nil then Exit;
  Start := UInt64(NativeUInt(Addr)) - Before;
  Region := MapsLineOf(UInt64(NativeUInt(Addr)));
  Result := Result + '; Region: ' + IfThen(Region <> '', Region, '<not mapped>') + sLineBreak;
  if Info.FuncName <> '' then
    Result := Result + Format('; %s (Line=%d - Offset=%d)', [Info.FuncName, Info.Line,
      Info.Line - Info.FuncLine]) + sLineBreak;

  // dump only if the whole range is inside the same readable region (otherwise SIGSEGV)
  RegionEnd := MapsLineOf(Start + Lines * 16 - 1);
  if (Region = '') or (Region <> MapsLineOf(Start)) or (Region <> RegionEnd) or
     (Copy(Region.Split([' '])[1], 1, 1) <> 'r') then
    Exit(Result + '  <memory dump is not possible: range is not readable>' + sLineBreak);

  Result := Result + sLineBreak + 'Memory Dump:' + sLineBreak;
  for i := 0 to Lines - 1 do
  begin
    P := PByte(NativeUInt(Start) + NativeUInt(i * 16));
    Hex := ''; Asc := '';
    for j := 0 to 15 do
    begin
      Hex := Hex + IntToHex(P[j], 2) + ' ';
      if (P[j] >= 32) and (P[j] < 127) then Asc := Asc + Char(P[j]) else Asc := Asc + '.';
    end;
    Result := Result + Format('%s: %s %s%s', [Hex16(Start + UInt64(i * 16)), Hex, Asc,
      IfThen((UInt64(NativeUInt(Addr)) >= Start + UInt64(i * 16)) and
             (UInt64(NativeUInt(Addr)) < Start + UInt64(i * 16 + 16)), '  <-- EXCEPTION', '')]) + sLineBreak;
  end;
  // can be disassembled on a developer machine with the same binary
  if Info.ModulePath <> '' then
    Result := Result + sLineBreak + '; Disassemble:' + sLineBreak +
      Format('objdump -d -C -l --no-show-raw-insn --start-address=0x%s --stop-address=0x%s "%s"',
        [IntToHex(Int64(Info.LinkAddress - 64), 1), IntToHex(Int64(Info.LinkAddress + 32), 1),
         Info.ModulePath]) + sLineBreak;
end;

{ ==================================================================== Report }

procedure EnsureStaticInfo;
begin
  if SInfo.Loaded then Exit;
  TMonitor.Enter(Lock);
  try
    if SInfo.Loaded then Exit;
    // each group is protected separately: if one fails, the rest is still there
    SafeValue('Process start', function: string begin ProcessStart := ProcessStartTime; Result := ''; end);
    SafeValue('User info', function: string begin LoadUserInfo; Result := ''; end);
    SafeValue('Computer info', function: string begin LoadComputerInfo; Result := ''; end);
    SafeValue('OS info', function: string begin LoadOsInfo; Result := ''; end);
    SInfo.Loaded := True;
  finally
    TMonitor.Exit(Lock);
  end;
end;

function BuildReportInternal(E: Exception; ExceptAddr: Pointer;
  const Frames: array of Pointer; ExactFirst: Boolean; out Id: string; out Count: Integer;
  out ShortTrace: string): string;
var
  Infos: TArray<TDwarfFrameInfo>;
  AddrInfo: TDwarfFrameInfo;
  Stack, ClsName, Msg, AddrStr: string;
  i: Integer;
begin
  ClsName := E.ClassName;
  Msg := E.Message;
  try
    Stack := StackTable(Frames, ExactFirst, Infos);
  except
    on Err: TObject do
    begin
      // the table could not be built - the stack still goes into the report as raw addresses
      Stack := '  <' + ReporterError('call stack table', Err) + '>' + sLineBreak +
        '  raw addresses:' + sLineBreak + RawFramesText(Length(Frames), Frames);
      SetLength(Infos, 0);
      if ReporterRaiseErrors then raise;
    end;
  end;
  Id := ExceptionId(ClsName, Infos);

  TMonitor.Enter(Lock);
  try
    if not IdCounters.TryGetValue(Id, Count) then Count := 0;
    Inc(Count);
    IdCounters.AddOrSetValue(Id, Count);
  finally
    TMonitor.Exit(Lock);
  end;

  // short trace (old format) - for E.StackTrace
  ShortTrace := '';
  for i := 0 to High(Frames) do
    ShortTrace := ShortTrace + DwarfBackTraceStr(Frames[i], not (ExactFirst and (i = 0))) + sLineBreak;

  DwarfResolveFrame(ExceptAddr, not ExactFirst, AddrInfo);
  AddrStr := Hex16(UInt64(NativeUInt(ExceptAddr)));
  if AddrInfo.FuncName <> '' then AddrStr := AddrStr + ' ' + AddrInfo.FuncName;
  if AddrInfo.Line > 0 then AddrStr := AddrStr + ' line ' + IntToStr(AddrInfo.Line) + ' of ' + AddrInfo.FileName;

  EnsureStaticInfo;

  Result :=
    'Linux exception report (DWARF)' + sLineBreak +
    SafeSection('Application', ApplicationSection) +
    Section('Exception') +
    Item('2.1', 'Date', FmtDate(Now)) +
    Item('2.2', 'Address', AddrStr) +
    Item('2.3', 'Module Name', IfThen(AddrInfo.ModuleName <> '', AddrInfo.ModuleName,
      ExtractFileName(ExeFile) + ' (address is outside of loaded modules)')) +
    Item('2.4', 'Module Version', PrgVersion) +
    Item('2.5', 'Type', ClsName) +
    Item('2.6', 'Message', Msg) +
    Item('2.7', 'ID', Id) +
    Item('2.8', 'Count', IntToStr(Count)) +
    Item('2.9', 'Status', IfThen(Count = 1, 'New', 'Repeated in this session')) +
    Item('2.10', 'Thread', Format('%d (%s)', [GetTid, ThreadNameOf(GetTid)])) +
    IfThen(AddrInfo.Error <> '', Item('2.11', 'Resolve error', AddrInfo.Error), '') +
    SafeSection('User', UserSection) +
    SafeSection('Active Controls', ActiveControlsSection) +
    SafeSection('Computer', ComputerSection) +
    SafeSection('Operating System', OsSection) +
    SafeSection('Network', NetworkSection) +
    Section('Call Stack Information') + Stack +
    SafeSection('Running Threads', ThreadsTable) +
    SafeSection('Modules Information', ModulesSection) +
    SafeSection('Process Information', ProcessSection) +
    SafeSection('Assembler Information',
      function: string
      begin
        Result := AssemblerSection(ExceptAddr, AddrInfo);
      end);
end;

function BuildExceptionReport(E: Exception; ExceptAddr: Pointer;
  const Frames: array of Pointer): string;
var Id, Short: string; Cnt: Integer;
begin
  Result := BuildReportInternal(E, ExceptAddr, Frames, False, Id, Cnt, Short);
end;

{ ====================================================================== Hook }

function IsIgnored(E: Exception): Boolean;
begin
  Result := True;
  if (E.ClassName = 'ENetURIException') and E.Message.Contains('Invalid URL') then //8281
    Exit;

  if E is EWriteError then
  begin
    WriteLog('File write errror ' + E.Message);
    Exit;
  end;

  if E is EFCreateError then
  begin
    WriteLog('File create errror ' + E.Message);
    Exit;
  end;

  Result := False;
end;

function StrToHeap(const S: string): Pointer;
var Sz: Integer;
begin
  Sz := (Length(S) + 1) * SizeOf(Char);
  GetMem(Result, Sz);
  Move(PChar(S)^, Result^, Sz);
end;

{ emergency file: the report could not be built, but the raw stack and the reason are saved }
procedure WriteFailureFile(const ClsName, Msg: string; ExcAddr: Pointer;
  N: Integer; const Buf: array of Pointer; const Failure: string);
var
  Txt, FileName: string;
begin
  Txt := 'EXCEPTION REPORTER FAILED' + sLineBreak +
    'Build datetime: ' + BUILD_DATE + sLineBreak +
    'Version: ' + PrgVersion + sLineBreak +
    'Date: ' + DateTimeToStr(Now) + sLineBreak +
    'Original exception: ' + ClsName + ': ' + Msg + sLineBreak +
    'Exception address: $' + IntToHex(Int64(NativeUInt(ExcAddr)), 16) + sLineBreak +
    'Reporter failure: ' + Failure + sLineBreak +
    'Raw call stack (resolve offline: addr2line -f -C -e <binary> <addr>):' + sLineBreak +
    RawFramesText(N, Buf);
  FileName := 'ExceptionReporterFailure_' + FormatDateTime('yyyymmdd_hhnnss_zzz', Now) + '.txt';
  try
    TFile.WriteAllText(LogDir + FileName, Txt, TEncoding.UTF8);
  except
    on E: TObject do
    begin
      // even the file cannot be written - stderr is the last resort
      {$I-}
      WriteLn(ErrOutput, Txt);
      WriteLn(ErrOutput, 'Cannot write ', FileName, ': ', E.ClassName);
      {$I+}
    end;
  end;
end;

{ Frames of the exception machinery: this hook, Exception.RaisingException, the RTL raise
  routines and the signal converter of hardware exceptions. }
const
  RuntimeErrorHelpers: array[0..22] of string = (
    'system.errorat', 'system.error', 'system._runerror',
    'system._intover', 'system._intdivbyzero', 'system._bounderr', 'system._rangeerr', 'system._iotest',
    'system._asclass', 'system._intfcast', 'system._abstracterror', 'system._assert',
    'system._dynarrayrangeerror', 'system._ustrrangeerror', 'system._outofmemerror',
    'system.sysutils.errorhandler', 'sysutils.errorhandler',
    'system.sysutils.asserterrorhandler', 'sysutils.asserterrorhandler',
    'system.sysutils.abstracterrorhandler', 'sysutils.abstracterrorhandler',
    'system.sysutils.raiseexceptobject', 'system.internal.excutils.signalconverter');

function IsRaiseMachinery(const Info: TDwarfFrameInfo; out IsSignal: Boolean): Boolean;
var
  U, C, P, Q: string;
  i: Integer;
begin
  DwarfSplitName(Info.FuncName, Info.FileName, U, C, P);
  Q := LowerCase(Info.FuncName);
  i := Pos('+$', Q); // dladdr form 'name+$offset'
  if i > 0 then SetLength(Q, i - 1);
  IsSignal := SameText(P, 'SignalConverter') or Q.EndsWith('.signalconverter');
  Result := IsSignal or MatchStr(Q, RuntimeErrorHelpers) or
    SameText(Info.FileName, 'LinuxStackTrace.pas') or     // this unit
    SameText(U, 'System.Internal.ExcUtils') or            // signal -> exception conversion
    MatchText(P, ['RaisingException', 'RaiseExceptObject', 'RaiseOuterException',
      'ThrowOuterException', '_RaiseExcept', '_RaiseAtExcept', '_InternalRaiseAtExcept',
      '_RaiseAgain', '_RaiseExceptObject', '_InternalRaiseExcept', 'RaiseExceptionObject']);
end;

{ Index of the first frame after the last frame of the exception machinery, -1 if the
  frames cannot be recognized (no debug info). ExactFirst = the exception came from a
  signal: that frame is the faulting instruction itself, not a return address. }
function FindFirstUserFrame(const Buf: array of Pointer; N: Integer; out ExactFirst: Boolean): Integer;
const
  MaxScan = 24; // the machinery is always at the top of the stack
var
  i, Last: Integer;
  Info: TDwarfFrameInfo;
  Sig, LastSig, Known: Boolean;
begin
  Result := -1;
  ExactFirst := False;
  Last := -1;
  LastSig := False;
  Known := False;
  for i := 0 to Min(N, MaxScan) - 1 do
  begin
    DwarfResolveFrame(Buf[i], True, Info);
    if Info.FuncName <> '' then Known := True;
    if IsRaiseMachinery(Info, Sig) then
    begin
      Last := i;
      LastSig := Sig;
    end;
  end;
  if (not Known) or (Last < 0) then Exit;
  // compiler helpers of System (System._IntDivByZero, System._BoundErr, ...) that sit right
  // below the machinery only report the error of their caller - skip them all generically
  while Last + 1 < N do
  begin
    DwarfResolveFrame(Buf[Last + 1], True, Info);
    if not LowerCase(Info.FuncName).StartsWith('system._') then Break;
    Inc(Last);
    LastSig := False; // the frame below a helper is a normal return address
  end;
  if Last + 1 >= N then Exit;
  Result := Last + 1;
  ExactFirst := LastSig;
end;

function GetExceptionStackInfo(P: PExceptionRecord): Pointer;
var
  Buf: array[0..127] of Pointer;
  Frames: TArray<Pointer>;
  N, Start, i, Cnt: Integer;
  ExactFirst: Boolean;
  E: Exception;
  ExcAddr: Pointer;
  Report, Short, Id, FileName, Res, ClsName, Msg, Failure: string;
begin
  Result := nil;
  if (P = nil) or (P.ExceptObject = nil) then Exit;

  if InHook then
  begin
    // exception inside the reporter: only remember its raw stack
    InnerCount := c_backtrace(@InnerFrames[0], Length(InnerFrames));
    Exit;
  end;

  if not (TObject(P.ExceptObject) is Exception) then Exit;
  E := Exception(P.ExceptObject);
  ExcAddr := P.ExceptionAddress;
  ClsName := E.ClassName;
  Msg := E.Message;
  N := 0;

  DwarfRaiseErrors := ReporterRaiseErrors; // the mode can be changed at runtime
  InHook := True;
  InnerCount := 0;
  try
    try
      // the filter is protected too: it writes to the log and may fail
      if IsIgnored(E) then Exit;

      // 1. The raw stack is captured BEFORE everything that may fail later
      N := c_backtrace(@Buf[0], Length(Buf));

      // 2. Where does the user code start? The number of RTL frames between raise and
      //    this hook varies (raise / raise in except / hardware exception via SignalConverter),
      //    so the frames of the exception machinery are recognized by function name.
      Start := FindFirstUserFrame(Buf, N, ExactFirst);
      if Start >= 0 then
        ExcAddr := Buf[Start]
      else
      // no debug info: match by exception address, otherwise skip a fixed number of frames
      if ExcAddr <> nil then
        for i := 0 to N - 1 do
          if (NativeUInt(Buf[i]) >= NativeUInt(ExcAddr)) and
             (NativeUInt(Buf[i]) - NativeUInt(ExcAddr) <= 16) then
          begin
            Start := i;
            Break;
          end;
      if Start < 0 then
      begin
        Start := DefaultSkip;
        ExactFirst := False;
        // P.ExceptionAddress is not reliable on Linux (Delphi 12 puts e.g. $8 there):
        // if it does not match any frame, the top reported frame is the exception address
        if N > 0 then ExcAddr := Buf[Min(Start, N - 1)];
      end;

      SetLength(Frames, 0);
      for i := Start to N - 1 do
      begin
        if Length(Frames) >= MaxStackFrames then Break;
        SetLength(Frames, Length(Frames) + 1);
        Frames[High(Frames)] := Buf[i];
      end;

      // 3. Report (each section is protected separately)
      Report := BuildReportInternal(E, ExcAddr, Frames, ExactFirst, Id, Cnt, Short);

      // 4. Writing
      if Cnt <= MaxReportsPerId then
      begin
        FileName := ClsName + '_' + Id + '.dwl';
        TMonitor.Enter(Lock);
        try
          TFile.WriteAllText(LogDir + FileName, Report, TEncoding.UTF8);
        finally
          TMonitor.Exit(Lock);
        end;
      end
      else
        WriteLog(Format('Exception %s (%s) repeated, ID=%s, count=%d', [ClsName, Msg, Id, Cnt]));

      // E.StackTrace - in the previous format
      Res := 'Build datetime: ' + BUILD_DATE + sLineBreak + 'Version: ' + PrgVersion + sLineBreak +
        ClsName + sLineBreak + Msg + sLineBreak + 'ID: ' + Id + sLineBreak + Short;
      Result := StrToHeap(Res);
    except
      on Err: TObject do
      begin
        // the report was not built completely: reason + its stack to the log, emergency file with the raw stack
        Failure := ReporterError('GetExceptionStackInfo', Err);
        WriteFailureFile(ClsName, Msg, ExcAddr, N, Buf, Failure);
        if Result = nil then
          Result := StrToHeap(ClsName + sLineBreak + Msg + sLineBreak +
            '<' + Failure + '>' + sLineBreak + 'raw call stack:' + sLineBreak + RawFramesText(N, Buf));
        if ReporterRaiseErrors then raise;
      end;
    end;
  finally
    InHook := False;
  end;
end;

function GetStackInfoString(Info: Pointer): string;
begin
  if Assigned(Info) then
    Result := PChar(Info)
  else
    Result := '';
end;

procedure CleanUpStackInfo(Info: Pointer);
begin
  if Assigned(Info) then
    FreeMem(Info);
end;

procedure StackTraceEnable;
begin
  DwarfRaiseErrors := ReporterRaiseErrors;
  DwarfOnError := DwarfErrorToLog;
  Exception.GetExceptionStackInfoProc := GetExceptionStackInfo;
  Exception.GetStackInfoStringProc := GetStackInfoString;
  Exception.CleanUpStackInfoProc := CleanUpStackInfo;
end;

procedure StackTraceDisable;
begin
  Exception.GetExceptionStackInfoProc := nil;
  Exception.GetStackInfoStringProc := nil;
  Exception.CleanUpStackInfoProc := nil;
end;

initialization
  // objects are created BEFORE the hook is installed
  Lock := TObject.Create;
  IdCounters := TDictionary<string, Integer>.Create;
  ExeFile := ReadLinkStr('/proc/self/exe');
  if ExeFile = '' then ExeFile := ParamStr(0);
  {$IFDEF DEBUG}
  StackTraceEnable;
  {$ELSE}
  {$IFOPT D+}
  StackTraceEnable;
  {$ENDIF}
  {$ENDIF}

finalization
  StackTraceDisable;
  FreeAndNil(IdCounters);
  FreeAndNil(Lock);

end.
