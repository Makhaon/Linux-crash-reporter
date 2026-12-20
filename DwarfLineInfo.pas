unit DwarfLineInfo;

{ ---------------------------------------------------------------------------
  Address -> "Func line N of File.pas" resolver for Delphi/Linux (ELF64, x86-64)
  using DWARF 2/3/4/5 embedded in the binary.

  Design (everything is lazy and built only on the first request):
    * module (exe/.so) is found with dl_iterate_phdr -> load bias + file name;
    * the ELF file is mmap'ed read-only (no copying; the kernel pages in only
      what is actually touched, unused 100+ MB of .debug_info is never read);
    * on first use per module a light index is built:
        - CU headers + root DIE of every CU (stmt_list, bases)
        - every line program in .debug_line is executed once only to learn
          sequence address bounds  -> sorted array [Lo,Hi) -> (line unit, CU)
    * per line unit:  full row table is decoded on demand and cached;
    * per CU:         DIE tree is walked on demand -> subprogram ranges + names
                      (DW_AT_specification / abstract_origin resolved,
                       names qualified by class / namespace / outer routine);
    * .symtab fallback with simple Itanium-name demangling;
    * foreign modules (libc, ...) -> dladdr symbol + offset.

  Caches are published lock-free (CAS), several threads may resolve at once.
  DwarfResolveList pre-loads all needed units/CUs in parallel (TParallel.For).
--------------------------------------------------------------------------- }

{$POINTERMATH ON}
{$RANGECHECKS OFF}
{$OVERFLOWCHECKS OFF}

{ comment out to avoid System.Threading usage }
{$DEFINE DWARF_PARALLEL}

interface

type
  TDwarfFrameInfo = record
    Address: Pointer;
    ModuleName: string;   // file name of exe / .so
    ModulePath: string;
    ModuleBase: UInt64;   // start of the first PT_LOAD segment
    Offset: UInt64;       // Address - ModuleBase
    LinkAddress: UInt64;  // address as in the ELF file (objdump/addr2line)
    FuncName: string;     // qualified: Unit.TClass.Method
    FileName: string;     // source file name without path
    Line: Integer;        // 0 if unknown
    FuncLine: Integer;    // first line of the routine, 0 if unknown
    IsMain: Boolean;
    HasDebugInfo: Boolean;
    Error: string;        // not empty if resolving failed (internal error)
  end;

type CodePointer = Pointer;

{ Structured resolve of one address (for tabular reports). }
function DwarfResolveFrame(Addr: CodePointer; IsReturnAddr: Boolean;
  out Info: TDwarfFrameInfo): Boolean;

{ Splits 'Fmx.Controls.TControl.Click' + 'FMX.Controls.pas' into
  unit 'FMX.Controls', class 'TControl', proc 'Click'. }
procedure DwarfSplitName(const FuncName, FileName: string;
  out UnitName, ClassName, ProcName: string);

{ Resolve one address. IsReturnAddr=True (addresses from backtrace) makes the
  lookup use Addr-1 so that the line of the CALL instruction is reported,
  not the following one (the same as gdb/addr2line do). Use False for an
  exact PC (e.g. ExceptAddr of an access violation). }
function DwarfBackTraceStr(Addr: CodePointer; IsReturnAddr: Boolean = True): string;

{ Resolve many addresses at once (parallel loading of needed tables). }
function DwarfResolveList(const Addrs: array of CodePointer;
  IsReturnAddr: Boolean = True): TArray<string>;

{ Capture current stack with backtrace() and resolve it.
  SkipFrames = 1 skips DwarfBackTrace itself. }
function DwarfBackTrace(SkipFrames: Integer = 1; MaxFrames: Integer = 64): string;

{ Stack of an exception, captured right now (call it while the exception is
  being raised / inside except-block before the stack is unwound).
  The stack is cut at ExceptAddr, so RTL frames are dropped automatically
  regardless of the Delphi version. If ExceptAddr is not found in the stack,
  it is printed as the first line, followed by the current stack. }
function DwarfExceptionBackTrace(ExceptAddr: Pointer; MaxFrames: Integer = 64): string;

{ Recommended: installs Exception.GetExceptionStackInfoProc & Co.
  At raise time only raw addresses are captured (cheap, a few microseconds),
  resolving to text happens only when E.StackTrace is read. }
procedure DwarfInstallExceptionHook;

{ Optional: build the module index in advance (e.g. from a background thread). }
procedure DwarfWarmUp;

type
  TDwarfErrorProc = procedure(const Msg: string);

var
  { Error policy of the resolver:
      False - an internal error is caught, reported via DwarfOnError (or stderr
              when not assigned) and written into the produced text as <error: ...>;
      True  - the exception is re-raised after being reported (to debug the resolver). }
  DwarfRaiseErrors: Boolean = False;
  DwarfOnError: TDwarfErrorProc = nil;

{ Reports an internal error according to the policy above (does not raise itself).
  Returns the text that was reported. }
function DwarfReportError(const Where: string; E: TObject): string;

var
  DwarfCacheLimit: NativeInt = 50 * 1024 * 1024; // bytes for cached tables
  DwarfAlwaysShowModule: Boolean = False;        // append [module] for main exe too
  DwarfShowFuncName: Boolean = True;

implementation

uses
  System.SysUtils, System.AnsiStrings, System.Classes, System.SyncObjs, System.Math,
  System.Generics.Collections, System.Generics.Defaults
  {$IFDEF DWARF_PARALLEL}, System.Threading{$ENDIF};

function DwarfReportError(const Where: string; E: TObject): string;
begin
  if E is Exception then
    Result := Where + ': ' + E.ClassName + ': ' + Exception(E).Message
  else if E <> nil then
    Result := Where + ': ' + E.ClassName
  else
    Result := Where + ': unknown error';
  if Assigned(DwarfOnError) then
  begin
    try
      DwarfOnError(Result);
    except
      on E2: TObject do
      begin
        // the logger itself failed: last resort is stderr
        {$I-}
        WriteLn(ErrOutput, '[DwarfLineInfo] ', Result);
        WriteLn(ErrOutput, '[DwarfLineInfo] DwarfOnError failed: ', E2.ClassName);
        {$I+}
      end;
    end;
  end
  else
  begin
    {$I-}
    WriteLn(ErrOutput, '[DwarfLineInfo] ', Result);
    {$I+}
  end;
end;

{ ---------------------------------------------------------------- libc --- }

const
  LIBC_SO  = 'libc.so.6';
  LIBDL_SO = 'libdl.so.2'; // stub on glibc >= 2.34, real lib on older ones

  O_RDONLY  = 0;
  O_CLOEXEC = $80000;
  SEEK_END  = 2;
  PROT_READ = 1;
  MAP_PRIVATE = 2;
  PT_LOAD = 1;

type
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

  TDlInfo = record
    dli_fname: PAnsiChar;
    dli_fbase: Pointer;
    dli_sname: PAnsiChar;
    dli_saddr: Pointer;
  end;

function c_open(Path: PAnsiChar; Flags: Integer): Integer; cdecl; external LIBC_SO name 'open';
function c_close(Fd: Integer): Integer; cdecl; external LIBC_SO name 'close';
function c_lseek(Fd: Integer; Offset: Int64; Whence: Integer): Int64; cdecl; external LIBC_SO name 'lseek';
function c_mmap(Addr: Pointer; Len: NativeUInt; Prot, Flags, Fd: Integer; Offset: Int64): Pointer; cdecl; external LIBC_SO name 'mmap';
function c_munmap(Addr: Pointer; Len: NativeUInt): Integer; cdecl; external LIBC_SO name 'munmap';
function c_dl_iterate_phdr(Cb: TPhdrCallback; Data: Pointer): Integer; cdecl; external LIBC_SO name 'dl_iterate_phdr';
function c_backtrace(Buffer: PPointer; Size: Integer): Integer; cdecl; external LIBC_SO name 'backtrace';
function c_dladdr(Addr: Pointer; var Info: TDlInfo): Integer; cdecl; external LIBDL_SO name 'dladdr';
function c_readlink(Path: PAnsiChar; Buf: PAnsiChar; Size: NativeUInt): NativeInt; cdecl; external LIBC_SO name 'readlink';

{ ------------------------------------------------------------ constants --- }

const
  // tags
  DW_TAG_class_type      = $02;
  DW_TAG_structure_type  = $13;
  DW_TAG_union_type      = $17;
  DW_TAG_module          = $1e;
  DW_TAG_subprogram      = $2e;
  DW_TAG_interface_type  = $38;
  DW_TAG_namespace       = $39;

  // attributes
  DW_AT_name              = $03;
  DW_AT_stmt_list         = $10;
  DW_AT_low_pc            = $11;
  DW_AT_high_pc           = $12;
  DW_AT_abstract_origin   = $31;
  DW_AT_specification     = $47;
  DW_AT_ranges            = $55;
  DW_AT_linkage_name      = $6e;
  DW_AT_str_offsets_base  = $72;
  DW_AT_addr_base         = $73;
  DW_AT_rnglists_base     = $74;
  DW_AT_MIPS_linkage_name = $2007;
  DW_AT_GNU_ranges_base   = $2132;
  DW_AT_GNU_addr_base     = $2133;

  // forms
  DW_FORM_addr = $01; DW_FORM_block2 = $03; DW_FORM_block4 = $04;
  DW_FORM_data2 = $05; DW_FORM_data4 = $06; DW_FORM_data8 = $07;
  DW_FORM_string = $08; DW_FORM_block = $09; DW_FORM_block1 = $0a;
  DW_FORM_data1 = $0b; DW_FORM_flag = $0c; DW_FORM_sdata = $0d;
  DW_FORM_strp = $0e; DW_FORM_udata = $0f; DW_FORM_ref_addr = $10;
  DW_FORM_ref1 = $11; DW_FORM_ref2 = $12; DW_FORM_ref4 = $13;
  DW_FORM_ref8 = $14; DW_FORM_ref_udata = $15; DW_FORM_indirect = $16;
  DW_FORM_sec_offset = $17; DW_FORM_exprloc = $18; DW_FORM_flag_present = $19;
  DW_FORM_strx = $1a; DW_FORM_addrx = $1b; DW_FORM_ref_sup4 = $1c;
  DW_FORM_strp_sup = $1d; DW_FORM_data16 = $1e; DW_FORM_line_strp = $1f;
  DW_FORM_ref_sig8 = $20; DW_FORM_implicit_const = $21; DW_FORM_loclistx = $22;
  DW_FORM_rnglistx = $23; DW_FORM_ref_sup8 = $24;
  DW_FORM_strx1 = $25; DW_FORM_strx2 = $26; DW_FORM_strx3 = $27; DW_FORM_strx4 = $28;
  DW_FORM_addrx1 = $29; DW_FORM_addrx2 = $2a; DW_FORM_addrx3 = $2b; DW_FORM_addrx4 = $2c;
  DW_FORM_GNU_addr_index = $1f01; DW_FORM_GNU_str_index = $1f02;
  DW_FORM_GNU_ref_alt = $1f20; DW_FORM_GNU_strp_alt = $1f21;

  // unit types (v5)
  DW_UT_compile = 1; DW_UT_partial = 3; DW_UT_skeleton = 4; DW_UT_split_compile = 5;

  // line program
  DW_LNS_copy = 1; DW_LNS_advance_pc = 2; DW_LNS_advance_line = 3;
  DW_LNS_set_file = 4; DW_LNS_set_column = 5; DW_LNS_negate_stmt = 6;
  DW_LNS_set_basic_block = 7; DW_LNS_const_add_pc = 8; DW_LNS_fixed_advance_pc = 9;
  DW_LNS_set_prologue_end = 10; DW_LNS_set_epilogue_begin = 11; DW_LNS_set_isa = 12;
  DW_LNE_end_sequence = 1; DW_LNE_set_address = 2;
  DW_LNCT_path = 1;

  // range lists (v5)
  DW_RLE_end_of_list = 0; DW_RLE_base_addressx = 1; DW_RLE_startx_endx = 2;
  DW_RLE_startx_length = 3; DW_RLE_offset_pair = 4; DW_RLE_base_address = 5;
  DW_RLE_start_end = 6; DW_RLE_start_length = 7;

  MaxAbbrevCode = 1 shl 20;

{ --------------------------------------------------------------- reader --- }

type
  TRd = record
    P, E: PByte;
    function U8: Byte; inline;
    function U16: Word; inline;
    function U32: Cardinal; inline;
    function U64: UInt64; inline;
    function UN(N: UInt64): UInt64;
    function Off(Is64: Boolean): UInt64; inline;
    function ULEB: UInt64;
    function SLEB: Int64;
    function CStr: PAnsiChar;
    procedure Skip(N: UInt64); inline;
  end;

function TRd.U8: Byte;
begin
  if P < E then begin Result := P^; Inc(P); end
  else Result := 0;
end;

function TRd.U16: Word;
begin
  if E - P >= 2 then begin Result := PWord(P)^; Inc(P, 2); end
  else begin P := E; Result := 0; end;
end;

function TRd.U32: Cardinal;
begin
  if E - P >= 4 then begin Result := PCardinal(P)^; Inc(P, 4); end
  else begin P := E; Result := 0; end;
end;

function TRd.U64: UInt64;
begin
  if E - P >= 8 then begin Result := PUInt64(P)^; Inc(P, 8); end
  else begin P := E; Result := 0; end;
end;

function TRd.UN(N: UInt64): UInt64;
var i: Integer;
begin
  case N of
    1: Result := U8;
    2: Result := U16;
    4: Result := U32;
    8: Result := U64;
  else
    Result := 0;
    if (N > 8) or (UInt64(E - P) < N) then begin P := E; Exit; end;
    for i := 0 to Integer(N) - 1 do
      Result := Result or (UInt64(P[i]) shl (8 * i));
    Inc(P, N);
  end;
end;

function TRd.Off(Is64: Boolean): UInt64;
begin
  if Is64 then Result := U64 else Result := U32;
end;

function TRd.ULEB: UInt64;
var B: Byte; Shift: Integer;
begin
  Result := 0; Shift := 0;
  while P < E do
  begin
    B := P^; Inc(P);
    if Shift < 64 then Result := Result or (UInt64(B and $7F) shl Shift);
    Inc(Shift, 7);
    if B < $80 then Exit;
  end;
end;

function TRd.SLEB: Int64;
var B: Byte; Shift: Integer; R: UInt64;
begin
  R := 0; Shift := 0; B := 0;
  while P < E do
  begin
    B := P^; Inc(P);
    if Shift < 64 then R := R or (UInt64(B and $7F) shl Shift);
    Inc(Shift, 7);
    if B < $80 then Break;
  end;
  if (Shift < 64) and ((B and $40) <> 0) then
    R := R or (not UInt64(0) shl Shift);
  Result := Int64(R);
end;

function TRd.CStr: PAnsiChar;
begin
  Result := PAnsiChar(P);
  while (P < E) and (P^ <> 0) do Inc(P);
  if P < E then Inc(P);
end;

procedure TRd.Skip(N: UInt64);
begin
  if N >= UInt64(E - P) then P := E else Inc(P, N);
end;

{ ---------------------------------------------------------------- types --- }

type
  TSect = record
    P: PByte;
    Size: NativeUInt;
  end;

  TCUInfo = record
    InfoOff, DieOff, UnitEnd: NativeUInt;
    Version: Word;
    AddrSize: Byte;
    Is64: Boolean;
    AbbrevOff: UInt64;
    StrOffBase, AddrBase, RngBase: UInt64;
    LowPC: UInt64;
    StmtList: UInt64;
    HasStmt: Boolean;
  end;

  TAttrVal = record
    Form: Cardinal;
    U: UInt64;
    S: PAnsiChar;
  end;

  TAbbrevAttr = record
    Name, Form: Cardinal;
    ImplConst: Int64;
  end;

  TAbbrev = record
    Code: UInt64;
    Tag: Cardinal;
    HasChildren: Boolean;
    First, Count: Integer;
  end;

  TAbbrevTable = record
    Codes: TArray<Integer>;
    Decls: TArray<TAbbrev>;
    Attrs: TArray<TAbbrevAttr>;
    function Find(Code: UInt64): Integer; inline;
  end;

  TAddrRange = record
    Lo, Hi: UInt64;
    LU, CU: Integer;
  end;

  TLineRow = record
    Addr: UInt64;
    Line: Integer;   // < 0 : end of sequence
    FileIdx: Integer;
  end;

  TLineSeq = record
    Start: UInt64;
    First, Count: Integer;
  end;

  TLineTable = class
  public
    Rows: TArray<TLineRow>;
    Count: Integer;
    Seqs: TArray<TLineSeq>;
    SeqCount: Integer;
    Files: TArray<PAnsiChar>;
    procedure AddRow(A: UInt64; Line, FileIdx: Integer); inline;
    procedure AddSeq(Start: UInt64; First, Cnt: Integer);
    procedure Finish;
    function MemSize: NativeInt;
    function Find(A: UInt64; out Line: Integer; out FileName: PAnsiChar): Boolean;
  end;

  TFuncRange = record
    Lo, Hi: UInt64;
    Name: string;
  end;

  TFuncTable = class
  public
    Ranges: TArray<TFuncRange>;
    Count: Integer;
    procedure Add(Lo, Hi: UInt64; const Name: string);
    function MemSize: NativeInt;
    function Find(A: UInt64; out Lo: UInt64): string;
  end;

  TSym = record
    Value, Size: UInt64;
    Name: PAnsiChar;
  end;

  TSymTable = class
  public
    Syms: TArray<TSym>;
    function Find(A: UInt64): PAnsiChar;
  end;

  TDwarfModule = class
  private
    FPath: string;
    FMap: Pointer;
    FMapSize: NativeUInt;
    FState: Integer; // 0 - not built, 1 - ok, 2 - failed
    FError: string;  // why the index could not be built
    FInfo, FAbbrev, FLine, FStr, FLineStr, FStrOffs, FAddr,
    FRangesS, FRngLists, FSymSect, FStrSect: TSect;
    FCUs: TArray<TCUInfo>;
    FLUOffsets: TArray<NativeUInt>;
    FRanges: TArray<TAddrRange>;
    FLineTabs: TArray<TLineTable>;
    FFuncTabs: TArray<TFuncTable>;
    FSymCache: TSymTable;
    FCacheBytes: Int64;
    function MapFile: Boolean;
    function ParseElf: Boolean;
    procedure BuildIndex;
    procedure ParseAbbrevs(Off: UInt64; var T: TAbbrevTable);
    function ReadForm(var R: TRd; Form: Cardinal; const CU: TCUInfo;
      ImplConst: Int64; out V: TAttrVal): Boolean;
    function SectStr(const S: TSect; Off: UInt64): PAnsiChar; inline;
    function StrX(const CU: TCUInfo; Idx: UInt64): PAnsiChar;
    function AddrX(const CU: TCUInfo; Idx: UInt64): UInt64;
    function FormStr(const V: TAttrVal; const CU: TCUInfo): PAnsiChar;
    function FormAddr(const V: TAttrVal; const CU: TCUInfo): UInt64;
    procedure ReadRootDie(var CU: TCUInfo; const T: TAbbrevTable);
    procedure ScanCUs(StmtMap: TDictionary<UInt64, Integer>);
    function ParseLineUnit(Off: NativeUInt; LU, CUIdx: Integer; Tab: TLineTable;
      var Rng: TArray<TAddrRange>; var RngCount: Integer): NativeUInt;
    procedure ReadFileTable(var R: TRd; Ver: Word; Is64: Boolean; AddrSize: Byte; Tab: TLineTable);
    procedure ReadDieRanges(const CU: TCUInfo; const V: TAttrVal; const Name: string; Tab: TFuncTable);
    function BuildFuncTable(CUIdx: Integer): TFuncTable;
    function FindRange(A: UInt64): Integer;
    function GetLineTab(LU: Integer; out Temp: Boolean): TLineTable;
    function GetFuncTab(CU: Integer; out Temp: Boolean): TFuncTable;
    function GetSymTab: TSymTable;
  public
    constructor Create(const APath: string);
    destructor Destroy; override;
    function EnsureIndex: Boolean;
    property Error: string read FError;
    procedure Prefetch(A: UInt64);
    function Resolve(A: UInt64; out Func, FileName: string; out Line, FuncLine: Integer): Boolean;
  end;

{ -------------------------------------------------------------- helpers --- }

function BaseName(P: PAnsiChar): string;
var Q, S: PAnsiChar;
begin
  if P = nil then Exit('');
  S := P; Q := P;
  while Q^ <> #0 do
  begin
    if (Q^ = '/') or (Q^ = '\') then S := Q + 1;
    Inc(Q);
  end;
  Result := UTF8ToString(S);
end;

function JoinName(const Parent: string; P: PAnsiChar): string;
begin
  if (P = nil) or (P^ = #0) then Exit(Parent);
  if Parent = '' then Result := UTF8ToString(P)
  else Result := Parent + '.' + UTF8ToString(P);
end;

{ _ZN6System7TObject4FreeEv -> System.TObject.Free }
function Demangle(S: PAnsiChar): string;
var P, E: PAnsiChar; N: Integer; Part: UTF8String;
begin
  if S = nil then Exit('');
  if (S[0] <> '_') or (S[1] <> 'Z') then Exit(UTF8ToString(S));
  E := S + System.AnsiStrings.StrLen(S);
  P := S + 2;
  if P^ = 'N' then Inc(P);
  while CharInSet(P^, ['K', 'V', 'r']) do Inc(P);
  Result := '';
  while CharInSet(P^, ['0'..'9']) do
  begin
    N := 0;
    while CharInSet(P^, ['0'..'9']) do
    begin
      N := N * 10 + Ord(P^) - Ord('0');
      Inc(P);
    end;
    if (N <= 0) or (N > E - P) then Break;
    SetString(Part, P, N);
    if Result <> '' then Result := Result + '.';
    Result := Result + UTF8ToString(Part);
    Inc(P, N);
  end;
  if Result = '' then Result := UTF8ToString(S);
end;

function TAbbrevTable.Find(Code: UInt64): Integer;
begin
  if Code < UInt64(Length(Codes)) then Result := Codes[Code] else Result := -1;
end;

{ ----------------------------------------------------------- TLineTable --- }

procedure TLineTable.AddRow(A: UInt64; Line, FileIdx: Integer);
begin
  if Count = Length(Rows) then
    if Count < 128 then SetLength(Rows, 256) else SetLength(Rows, Count * 2);
  Rows[Count].Addr := A;
  Rows[Count].Line := Line;
  Rows[Count].FileIdx := FileIdx;
  Inc(Count);
end;

procedure TLineTable.AddSeq(Start: UInt64; First, Cnt: Integer);
begin
  if SeqCount = Length(Seqs) then
    SetLength(Seqs, Max(16, SeqCount * 2));
  Seqs[SeqCount].Start := Start;
  Seqs[SeqCount].First := First;
  Seqs[SeqCount].Count := Cnt;
  Inc(SeqCount);
end;

procedure TLineTable.Finish;
var
  i, Sorted, N: Integer;
  NewRows: TArray<TLineRow>;
begin
  // rows inside a sequence are already ordered; order sequences by address
  Sorted := 1;
  for i := 1 to SeqCount - 1 do
    if Seqs[i].Start < Seqs[i - 1].Start then begin Sorted := 0; Break; end;
  if Sorted = 0 then
  begin
    TArray.Sort<TLineSeq>(Seqs, TComparer<TLineSeq>.Construct(
      function(const L, R: TLineSeq): Integer
      begin
        if L.Start < R.Start then Result := -1
        else if L.Start > R.Start then Result := 1
        else Result := 0;
      end), 0, SeqCount);
    SetLength(NewRows, Count);
    N := 0;
    for i := 0 to SeqCount - 1 do
    begin
      if Seqs[i].Count > 0 then
        Move(Rows[Seqs[i].First], NewRows[N], Seqs[i].Count * SizeOf(TLineRow));
      Inc(N, Seqs[i].Count);
    end;
    Rows := NewRows;
    Count := N;
  end;
  SetLength(Rows, Count);
  Seqs := nil;
  SeqCount := 0;
end;

function TLineTable.MemSize: NativeInt;
begin
  Result := InstanceSize + Count * SizeOf(TLineRow) + Length(Files) * SizeOf(Pointer);
end;

function TLineTable.Find(A: UInt64; out Line: Integer; out FileName: PAnsiChar): Boolean;
var L, H, M, I: Integer;
begin
  Result := False; Line := 0; FileName := nil;
  L := 0; H := Count - 1;
  // last row with Addr <= A
  while L <= H do
  begin
    M := (L + H) shr 1;
    if Rows[M].Addr <= A then L := M + 1 else H := M - 1;
  end;
  if (H < 0) or (Rows[H].Line < 0) then Exit;
  // line 0 = compiler-generated code (Delphi 13 emits it e.g. around calls):
  // take the nearest real line of the same sequence, backwards first
  I := H;
  while (I > 0) and (Rows[I].Line = 0) and (Rows[I - 1].Line >= 0) do Dec(I);
  if Rows[I].Line = 0 then
  begin
    I := H;
    while (I + 1 < Count) and (Rows[I].Line = 0) and (Rows[I + 1].Line >= 0) do Inc(I);
  end;
  if Rows[I].Line > 0 then H := I;
  Line := Rows[H].Line;
  if (Rows[H].FileIdx >= 0) and (Rows[H].FileIdx < Length(Files)) then
    FileName := Files[Rows[H].FileIdx];
  Result := True;
end;

{ ----------------------------------------------------------- TFuncTable --- }

procedure TFuncTable.Add(Lo, Hi: UInt64; const Name: string);
begin
  if Count = Length(Ranges) then
    SetLength(Ranges, Max(64, Count * 2));
  Ranges[Count].Lo := Lo;
  Ranges[Count].Hi := Hi;
  Ranges[Count].Name := Name;
  Inc(Count);
end;

function TFuncTable.MemSize: NativeInt;
var i: Integer;
begin
  Result := InstanceSize + Length(Ranges) * SizeOf(TFuncRange);
  for i := 0 to Count - 1 do
    Inc(Result, Length(Ranges[i].Name) * SizeOf(Char)); // upper bound (strings are shared)
end;

function TFuncTable.Find(A: UInt64; out Lo: UInt64): string;
var i: Integer; Best: UInt64;
begin
  // the innermost (smallest) range wins: nested routines
  Result := '';
  Lo := 0;
  Best := High(UInt64);
  for i := 0 to Count - 1 do
    if (A >= Ranges[i].Lo) and (A < Ranges[i].Hi) and
       (Ranges[i].Hi - Ranges[i].Lo < Best) and (Ranges[i].Name <> '') then
    begin
      Best := Ranges[i].Hi - Ranges[i].Lo;
      Result := Ranges[i].Name;
      Lo := Ranges[i].Lo;
    end;
end;

{ ------------------------------------------------------------ TSymTable --- }

function TSymTable.Find(A: UInt64): PAnsiChar;
var L, H, M: Integer;
begin
  Result := nil;
  L := 0; H := High(Syms);
  while L <= H do
  begin
    M := (L + H) shr 1;
    if Syms[M].Value <= A then L := M + 1 else H := M - 1;
  end;
  if H < 0 then Exit;
  if (Syms[H].Size = 0) or (A < Syms[H].Value + Syms[H].Size) then
    Result := Syms[H].Name;
end;

{ --------------------------------------------------------- TDwarfModule --- }

constructor TDwarfModule.Create(const APath: string);
begin
  inherited Create;
  FPath := APath;
end;

destructor TDwarfModule.Destroy;
var i: Integer;
begin
  for i := 0 to High(FLineTabs) do FLineTabs[i].Free;
  for i := 0 to High(FFuncTabs) do FFuncTabs[i].Free;
  FSymCache.Free;
  if FMap <> nil then c_munmap(FMap, FMapSize);
  inherited;
end;

function TDwarfModule.MapFile: Boolean;
var
  Fd: Integer;
  Sz: Int64;
  P: Pointer;
  Path: UTF8String;
begin
  Result := False;
  Path := UTF8String(FPath);
  Fd := c_open(PAnsiChar(Path), O_RDONLY or O_CLOEXEC);
  if Fd < 0 then Exit;
  try
    Sz := c_lseek(Fd, 0, SEEK_END);
    if Sz < SizeOf(UInt64) * 8 then Exit;
    P := c_mmap(nil, NativeUInt(Sz), PROT_READ, MAP_PRIVATE, Fd, 0);
    if (P = nil) or (NativeInt(P) = -1) then Exit;
    FMap := P;
    FMapSize := NativeUInt(Sz);
    Result := True;
  finally
    c_close(Fd);
  end;
end;

type
  TElf64Ehdr = packed record
    e_ident: array[0..15] of Byte;
    e_type, e_machine: Word;
    e_version: Cardinal;
    e_entry, e_phoff, e_shoff: UInt64;
    e_flags: Cardinal;
    e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx: Word;
  end;
  PElf64Ehdr = ^TElf64Ehdr;

  TElf64Shdr = packed record
    sh_name, sh_type: Cardinal;
    sh_flags, sh_addr, sh_offset, sh_size: UInt64;
    sh_link, sh_info: Cardinal;
    sh_addralign, sh_entsize: UInt64;
  end;
  PElf64Shdr = ^TElf64Shdr;

  TElf64Sym = packed record
    st_name: Cardinal;
    st_info, st_other: Byte;
    st_shndx: Word;
    st_value, st_size: UInt64;
  end;
  PElf64Sym = ^TElf64Sym;

function TDwarfModule.ParseElf: Boolean;
const
  SHT_NOBITS = 8;
  SHF_COMPRESSED = $800;
var
  H: PElf64Ehdr;
  Sh, StrSh: PElf64Shdr;
  ShNum, ShStrNdx, i: Cardinal;
  Base: PByte;
  Name: PAnsiChar;
  S: TSect;
begin
  Result := False;
  Base := FMap;
  H := FMap;
  if (H.e_ident[0] <> $7F) or (H.e_ident[1] <> Ord('E')) or (H.e_ident[2] <> Ord('L')) or
     (H.e_ident[3] <> Ord('F')) or (H.e_ident[4] <> 2 {64-bit}) or (H.e_ident[5] <> 1 {LE}) then Exit;
  if (H.e_shoff = 0) or (H.e_shentsize <> SizeOf(TElf64Shdr)) then Exit;
  if H.e_shoff + SizeOf(TElf64Shdr) > FMapSize then Exit;
  Sh := PElf64Shdr(Base + H.e_shoff);
  ShNum := H.e_shnum;
  if ShNum = 0 then ShNum := Sh[0].sh_size;
  ShStrNdx := H.e_shstrndx;
  if ShStrNdx = $FFFF then ShStrNdx := Sh[0].sh_link;
  if (H.e_shoff + UInt64(ShNum) * SizeOf(TElf64Shdr) > FMapSize) or (ShStrNdx >= ShNum) then Exit;
  StrSh := @Sh[ShStrNdx];
  if StrSh.sh_offset + StrSh.sh_size > FMapSize then Exit;

  for i := 0 to ShNum - 1 do
  begin
    if (Sh[i].sh_type = SHT_NOBITS) or ((Sh[i].sh_flags and SHF_COMPRESSED) <> 0) then Continue;
    if (Sh[i].sh_offset + Sh[i].sh_size > FMapSize) or (Sh[i].sh_name >= StrSh.sh_size) then Continue;
    Name := PAnsiChar(Base + StrSh.sh_offset + Sh[i].sh_name);
    S.P := Base + Sh[i].sh_offset;
    S.Size := Sh[i].sh_size;
    if S.Size = 0 then Continue;
    if      System.AnsiStrings.StrComp(Name, '.debug_info') = 0        then FInfo := S
    else if System.AnsiStrings.StrComp(Name, '.debug_abbrev') = 0      then FAbbrev := S
    else if System.AnsiStrings.StrComp(Name, '.debug_line') = 0        then FLine := S
    else if System.AnsiStrings.StrComp(Name, '.debug_str') = 0         then FStr := S
    else if System.AnsiStrings.StrComp(Name, '.debug_line_str') = 0    then FLineStr := S
    else if System.AnsiStrings.StrComp(Name, '.debug_str_offsets') = 0 then FStrOffs := S
    else if System.AnsiStrings.StrComp(Name, '.debug_addr') = 0        then FAddr := S
    else if System.AnsiStrings.StrComp(Name, '.debug_ranges') = 0      then FRangesS := S
    else if System.AnsiStrings.StrComp(Name, '.debug_rnglists') = 0    then FRngLists := S
    else if System.AnsiStrings.StrComp(Name, '.symtab') = 0 then
    begin
      FSymSect := S;
      if (Sh[i].sh_link < ShNum) and
         (Sh[Sh[i].sh_link].sh_offset + Sh[Sh[i].sh_link].sh_size <= FMapSize) then
      begin
        FStrSect.P := Base + Sh[Sh[i].sh_link].sh_offset;
        FStrSect.Size := Sh[Sh[i].sh_link].sh_size;
      end;
    end;
  end;
  Result := True;
end;

procedure TDwarfModule.ParseAbbrevs(Off: UInt64; var T: TAbbrevTable);
var
  R: TRd;
  Code, AName, AForm, MaxCode: UInt64;
  D: TAbbrev;
  A: TAbbrevAttr;
  NDecl, NAttr, i: Integer;
begin
  T.Codes := nil; T.Decls := nil; T.Attrs := nil;
  if Off >= FAbbrev.Size then Exit;
  R.P := FAbbrev.P + Off;
  R.E := FAbbrev.P + FAbbrev.Size;
  NDecl := 0; NAttr := 0; MaxCode := 0;
  SetLength(T.Decls, 64);
  SetLength(T.Attrs, 512);
  while R.P < R.E do
  begin
    Code := R.ULEB;
    if (Code = 0) or (Code > MaxAbbrevCode) then Break;
    D.Code := Code;
    D.Tag := Cardinal(R.ULEB);
    D.HasChildren := R.U8 <> 0;
    D.First := NAttr;
    while R.P < R.E do
    begin
      AName := R.ULEB;
      AForm := R.ULEB;
      A.ImplConst := 0;
      if AForm = DW_FORM_implicit_const then A.ImplConst := R.SLEB;
      if (AName = 0) and (AForm = 0) then Break;
      if NAttr = Length(T.Attrs) then SetLength(T.Attrs, NAttr * 2);
      A.Name := Cardinal(AName);
      A.Form := Cardinal(AForm);
      T.Attrs[NAttr] := A;
      Inc(NAttr);
    end;
    D.Count := NAttr - D.First;
    if NDecl = Length(T.Decls) then SetLength(T.Decls, NDecl * 2);
    T.Decls[NDecl] := D;
    Inc(NDecl);
    if Code > MaxCode then MaxCode := Code;
  end;
  SetLength(T.Decls, NDecl);
  SetLength(T.Attrs, NAttr);
  SetLength(T.Codes, MaxCode + 1);
  for i := 0 to High(T.Codes) do T.Codes[i] := -1;
  for i := 0 to NDecl - 1 do T.Codes[T.Decls[i].Code] := i;
end;

function TDwarfModule.ReadForm(var R: TRd; Form: Cardinal; const CU: TCUInfo;
  ImplConst: Int64; out V: TAttrVal): Boolean;
begin
  Result := True;
  V.Form := Form; V.U := 0; V.S := nil;
  case Form of
    DW_FORM_addr:                   V.U := R.UN(CU.AddrSize);
    DW_FORM_block2:                 R.Skip(R.U16);
    DW_FORM_block4:                 R.Skip(R.U32);
    DW_FORM_data2, DW_FORM_ref2,
    DW_FORM_strx2, DW_FORM_addrx2:  V.U := R.U16;
    DW_FORM_data4, DW_FORM_ref4, DW_FORM_ref_sup4,
    DW_FORM_strx4, DW_FORM_addrx4:  V.U := R.U32;
    DW_FORM_data8, DW_FORM_ref8,
    DW_FORM_ref_sig8, DW_FORM_ref_sup8: V.U := R.U64;
    DW_FORM_string:                 V.S := R.CStr;
    DW_FORM_block, DW_FORM_exprloc: R.Skip(R.ULEB);
    DW_FORM_block1:                 R.Skip(R.U8);
    DW_FORM_data1, DW_FORM_ref1, DW_FORM_flag,
    DW_FORM_strx1, DW_FORM_addrx1:  V.U := R.U8;
    DW_FORM_strx3, DW_FORM_addrx3:  V.U := R.UN(3);
    DW_FORM_sdata:                  V.U := UInt64(R.SLEB);
    DW_FORM_udata, DW_FORM_ref_udata, DW_FORM_strx, DW_FORM_addrx,
    DW_FORM_loclistx, DW_FORM_rnglistx,
    DW_FORM_GNU_addr_index, DW_FORM_GNU_str_index: V.U := R.ULEB;
    DW_FORM_strp, DW_FORM_line_strp, DW_FORM_sec_offset, DW_FORM_strp_sup,
    DW_FORM_GNU_ref_alt, DW_FORM_GNU_strp_alt: V.U := R.Off(CU.Is64);
    DW_FORM_ref_addr:
      if CU.Version <= 2 then V.U := R.UN(CU.AddrSize) else V.U := R.Off(CU.Is64);
    DW_FORM_flag_present:           V.U := 1;
    DW_FORM_implicit_const:         V.U := UInt64(ImplConst);
    DW_FORM_data16:                 R.Skip(16);
    DW_FORM_indirect:
      begin
        Form := Cardinal(R.ULEB);
        if Form = DW_FORM_indirect then Exit(False);
        Result := ReadForm(R, Form, CU, ImplConst, V);
      end;
  else
    Result := False; // unknown form: the rest of the unit cannot be parsed
  end;
end;

function TDwarfModule.SectStr(const S: TSect; Off: UInt64): PAnsiChar;
begin
  if Off < S.Size then Result := PAnsiChar(S.P + Off) else Result := nil;
end;

function TDwarfModule.StrX(const CU: TCUInfo; Idx: UInt64): PAnsiChar;
var Sz, Pos, Off: UInt64; Base: UInt64;
begin
  Result := nil;
  if CU.Is64 then Sz := 8 else Sz := 4;
  Base := CU.StrOffBase;
  if Base = 0 then Base := 2 * Sz; // header of .debug_str_offsets (v5)
  Pos := Base + Idx * Sz;
  if Pos + Sz > FStrOffs.Size then Exit;
  if Sz = 8 then Off := PUInt64(FStrOffs.P + Pos)^ else Off := PCardinal(FStrOffs.P + Pos)^;
  Result := SectStr(FStr, Off);
end;

function TDwarfModule.AddrX(const CU: TCUInfo; Idx: UInt64): UInt64;
var Pos: UInt64;
begin
  Result := 0;
  Pos := CU.AddrBase + Idx * CU.AddrSize;
  if Pos + CU.AddrSize > FAddr.Size then Exit;
  if CU.AddrSize = 8 then Result := PUInt64(FAddr.P + Pos)^
  else Result := PCardinal(FAddr.P + Pos)^;
end;

function TDwarfModule.FormStr(const V: TAttrVal; const CU: TCUInfo): PAnsiChar;
begin
  case V.Form of
    DW_FORM_string:     Result := V.S;
    DW_FORM_strp:       Result := SectStr(FStr, V.U);
    DW_FORM_line_strp:  Result := SectStr(FLineStr, V.U);
    DW_FORM_strx, DW_FORM_strx1, DW_FORM_strx2, DW_FORM_strx3, DW_FORM_strx4,
    DW_FORM_GNU_str_index: Result := StrX(CU, V.U);
  else
    Result := nil;
  end;
end;

function TDwarfModule.FormAddr(const V: TAttrVal; const CU: TCUInfo): UInt64;
begin
  case V.Form of
    DW_FORM_addrx, DW_FORM_addrx1, DW_FORM_addrx2, DW_FORM_addrx3, DW_FORM_addrx4,
    DW_FORM_GNU_addr_index: Result := AddrX(CU, V.U);
  else
    Result := V.U;
  end;
end;

procedure TDwarfModule.ReadRootDie(var CU: TCUInfo; const T: TAbbrevTable);
var
  R: TRd;
  Ab, i: Integer;
  V, LowV: TAttrVal;
  HasLow: Boolean;
begin
  R.P := FInfo.P + CU.DieOff;
  R.E := FInfo.P + CU.UnitEnd;
  Ab := T.Find(R.ULEB);
  if Ab < 0 then Exit;
  HasLow := False;
  for i := T.Decls[Ab].First to T.Decls[Ab].First + T.Decls[Ab].Count - 1 do
  begin
    if not ReadForm(R, T.Attrs[i].Form, CU, T.Attrs[i].ImplConst, V) then Break;
    case T.Attrs[i].Name of
      DW_AT_stmt_list:        begin CU.StmtList := V.U; CU.HasStmt := True; end;
      DW_AT_low_pc:           begin LowV := V; HasLow := True; end;
      DW_AT_str_offsets_base: CU.StrOffBase := V.U;
      DW_AT_addr_base, DW_AT_GNU_addr_base:     CU.AddrBase := V.U;
      DW_AT_rnglists_base, DW_AT_GNU_ranges_base: CU.RngBase := V.U;
    end;
  end;
  // bases may follow low_pc inside the DIE -> resolve after the loop
  if HasLow then CU.LowPC := FormAddr(LowV, CU);
end;

procedure TDwarfModule.ScanCUs(StmtMap: TDictionary<UInt64, Integer>);
var
  R: TRd;
  Off, UnitEnd: NativeUInt;
  Len: UInt64;
  CU: TCUInfo;
  UT: Byte;
  N: Integer;
  Tab: TAbbrevTable;
  TabOff: UInt64;
  Ok: Boolean;
begin
  N := 0;
  TabOff := High(UInt64);
  Off := 0;
  while Off + 11 <= FInfo.Size do
  begin
    R.P := FInfo.P + Off;
    R.E := FInfo.P + FInfo.Size;
    CU := Default(TCUInfo);
    Len := R.U32;
    if Len = $FFFFFFFF then begin Len := R.U64; CU.Is64 := True; end
    else if Len >= $FFFFFFF0 then Break;
    if (Len = 0) or (Len > UInt64(R.E - R.P)) then Break;
    UnitEnd := NativeUInt(R.P - FInfo.P) + Len;
    CU.InfoOff := Off;
    CU.UnitEnd := UnitEnd;
    CU.Version := R.U16;
    Ok := True;
    if CU.Version >= 5 then
    begin
      UT := R.U8;
      CU.AddrSize := R.U8;
      CU.AbbrevOff := R.Off(CU.Is64);
      case UT of
        DW_UT_compile, DW_UT_partial: ;
        DW_UT_skeleton, DW_UT_split_compile: R.Skip(8);
      else
        Ok := False; // type units carry no code
      end;
    end
    else if CU.Version >= 2 then
    begin
      CU.AbbrevOff := R.Off(CU.Is64);
      CU.AddrSize := R.U8;
    end
    else
      Ok := False;

    if Ok and (CU.AddrSize in [4, 8]) then
    begin
      CU.DieOff := NativeUInt(R.P - FInfo.P);
      if CU.AbbrevOff <> TabOff then
      begin
        ParseAbbrevs(CU.AbbrevOff, Tab);
        TabOff := CU.AbbrevOff;
      end;
      ReadRootDie(CU, Tab);
      if N = Length(FCUs) then SetLength(FCUs, Max(256, N * 2));
      FCUs[N] := CU;
      if CU.HasStmt and not StmtMap.ContainsKey(CU.StmtList) then
        StmtMap.Add(CU.StmtList, N);
      Inc(N);
    end;
    Off := UnitEnd;
  end;
  SetLength(FCUs, N);
end;

procedure TDwarfModule.ReadFileTable(var R: TRd; Ver: Word; Is64: Boolean;
  AddrSize: Byte; Tab: TLineTable);
var
  Fmt: array[0..63] of record CT, Form: Cardinal; end;
  FmtCnt, i, j, N: Integer;
  Cnt: UInt64;
  S: PAnsiChar;
  V: TAttrVal;
  FakeCU: TCUInfo;
begin
  N := 0;
  if Ver < 5 then
  begin
    // include_directories: list of strings terminated by empty string
    while R.P < R.E do
    begin
      S := R.CStr;
      if S^ = #0 then Break;
    end;
    SetLength(Tab.Files, 16);
    Tab.Files[0] := nil; // files are 1-based
    N := 1;
    while R.P < R.E do
    begin
      S := R.CStr;
      if S^ = #0 then Break;
      R.ULEB; R.ULEB; R.ULEB; // dir, mtime, length
      if N = Length(Tab.Files) then SetLength(Tab.Files, N * 2);
      Tab.Files[N] := S;
      Inc(N);
    end;
    SetLength(Tab.Files, N);
    Exit;
  end;

  FakeCU := Default(TCUInfo);
  FakeCU.Version := Ver;
  FakeCU.Is64 := Is64;
  FakeCU.AddrSize := AddrSize;

  // v5 directories: skip
  FmtCnt := R.U8;
  if FmtCnt > Length(Fmt) then Exit;
  for i := 0 to FmtCnt - 1 do
  begin
    Fmt[i].CT := Cardinal(R.ULEB);
    Fmt[i].Form := Cardinal(R.ULEB);
  end;
  Cnt := R.ULEB;
  while (Cnt > 0) and (R.P < R.E) do
  begin
    for j := 0 to FmtCnt - 1 do
      if not ReadForm(R, Fmt[j].Form, FakeCU, 0, V) then Exit;
    Dec(Cnt);
  end;

  // v5 files (0-based)
  FmtCnt := R.U8;
  if FmtCnt > Length(Fmt) then Exit;
  for i := 0 to FmtCnt - 1 do
  begin
    Fmt[i].CT := Cardinal(R.ULEB);
    Fmt[i].Form := Cardinal(R.ULEB);
  end;
  Cnt := R.ULEB;
  if Cnt > 1000000 then Exit;
  SetLength(Tab.Files, Cnt);
  while (UInt64(N) < Cnt) and (R.P < R.E) do
  begin
    Tab.Files[N] := nil;
    for j := 0 to FmtCnt - 1 do
    begin
      if not ReadForm(R, Fmt[j].Form, FakeCU, 0, V) then
      begin
        SetLength(Tab.Files, N);
        Exit;
      end;
      if Fmt[j].CT = DW_LNCT_path then
        Tab.Files[N] := FormStr(V, FakeCU);
    end;
    Inc(N);
  end;
  SetLength(Tab.Files, N);
end;

{ Executes one line program.
  Tab <> nil : fills the row table;
  Tab =  nil : only collects sequence bounds into Rng.
  Returns offset of the next unit. }
function TDwarfModule.ParseLineUnit(Off: NativeUInt; LU, CUIdx: Integer; Tab: TLineTable;
  var Rng: TArray<TAddrRange>; var RngCount: Integer): NativeUInt;
var
  R: TRd;
  Len, HdrLen, ExtLen: UInt64;
  Is64: Boolean;
  Ver: Word;
  AddrSize, MinInst, LineRange, OpBase, Op, SubOp: Byte;
  LineBase: ShortInt;
  StdLens: array[0..255] of Byte;
  ProgStart, ExtEnd: PByte;
  Addr, SeqStart: UInt64;
  Line: Int64;
  FileNo: UInt64;
  InSeq: Boolean;
  SeqFirst, i, Adj: Integer;

  procedure EmitRow;
  begin
    if not InSeq then
    begin
      InSeq := True;
      SeqStart := Addr;
      if Tab <> nil then SeqFirst := Tab.Count;
    end;
    if Tab <> nil then
      Tab.AddRow(Addr, Integer(Line), Integer(FileNo));
  end;

  procedure EmitEnd;
  begin
    if InSeq then
    begin
      // sequences starting at 0 belong to discarded code (seen in Delphi 12)
      if Tab <> nil then
      begin
        if SeqStart = 0 then
          Tab.Count := SeqFirst
        else
        begin
          Tab.AddRow(Addr, -1, 0);
          Tab.AddSeq(SeqStart, SeqFirst, Tab.Count - SeqFirst);
        end;
      end
      else if (SeqStart <> 0) and (Addr > SeqStart) then
      begin
        if RngCount = Length(Rng) then SetLength(Rng, Max(1024, RngCount * 2));
        Rng[RngCount].Lo := SeqStart;
        Rng[RngCount].Hi := Addr;
        Rng[RngCount].LU := LU;
        Rng[RngCount].CU := CUIdx;
        Inc(RngCount);
      end;
    end;
    InSeq := False;
    Addr := 0; Line := 1; FileNo := 1;
  end;

begin
  Result := FLine.Size;
  R.P := FLine.P + Off;
  R.E := FLine.P + FLine.Size;
  Len := R.U32;
  Is64 := False;
  if Len = $FFFFFFFF then begin Len := R.U64; Is64 := True; end
  else if Len >= $FFFFFFF0 then Exit;
  if (Len = 0) or (Len > UInt64(R.E - R.P)) then Exit;
  R.E := R.P + Len;
  Result := NativeUInt(R.E - FLine.P);

  Ver := R.U16;
  if (Ver < 2) or (Ver > 5) then Exit;
  AddrSize := 8;
  if Ver >= 5 then
  begin
    AddrSize := R.U8;
    R.U8; // segment selector size
  end;
  HdrLen := R.Off(Is64);
  if HdrLen > UInt64(R.E - R.P) then Exit;
  ProgStart := R.P + HdrLen;
  MinInst := R.U8;
  if Ver >= 4 then R.U8; // maximum_operations_per_instruction
  R.U8;                  // default_is_stmt
  LineBase := ShortInt(R.U8);
  LineRange := R.U8;
  OpBase := R.U8;
  if LineRange = 0 then Exit;
  FillChar(StdLens, SizeOf(StdLens), 0);
  for i := 1 to Integer(OpBase) - 1 do StdLens[i] := R.U8;
  if Tab <> nil then
    ReadFileTable(R, Ver, Is64, AddrSize, Tab);

  R.P := ProgStart;
  Addr := 0; Line := 1; FileNo := 1;
  InSeq := False; SeqStart := 0; SeqFirst := 0;

  while R.P < R.E do
  begin
    Op := R.U8;
    if Op >= OpBase then
    begin
      Adj := Op - OpBase;
      Inc(Addr, UInt64(Adj div LineRange) * MinInst);
      Inc(Line, LineBase + (Adj mod LineRange));
      EmitRow;
    end
    else
      case Op of
        0:
          begin
            ExtLen := R.ULEB;
            if (ExtLen = 0) or (ExtLen > UInt64(R.E - R.P)) then Break;
            ExtEnd := R.P + ExtLen;
            SubOp := R.U8;
            case SubOp of
              DW_LNE_end_sequence: EmitEnd;
              DW_LNE_set_address:  Addr := R.UN(ExtLen - 1);
            end;
            R.P := ExtEnd;
          end;
        DW_LNS_copy:             EmitRow;
        DW_LNS_advance_pc:       Inc(Addr, R.ULEB * MinInst);
        DW_LNS_advance_line:     Inc(Line, R.SLEB);
        DW_LNS_set_file:         FileNo := R.ULEB;
        DW_LNS_set_column:       R.ULEB;
        DW_LNS_negate_stmt, DW_LNS_set_basic_block,
        DW_LNS_set_prologue_end, DW_LNS_set_epilogue_begin: ;
        DW_LNS_const_add_pc:     Inc(Addr, UInt64((255 - OpBase) div LineRange) * MinInst);
        DW_LNS_fixed_advance_pc: Inc(Addr, R.U16);
        DW_LNS_set_isa:          R.ULEB;
      else
        for i := 1 to StdLens[Op] do R.ULEB;
      end;
  end;
end;

procedure TDwarfModule.BuildIndex;
var
  StmtMap: TDictionary<UInt64, Integer>;
  Off, Next: NativeUInt;
  LU, CUIdx, RngCount, i, N: Integer;
begin
  if not MapFile then Exit;
  if not ParseElf then Exit;
  if (FInfo.P = nil) and (FLine.P = nil) then Exit;

  StmtMap := TDictionary<UInt64, Integer>.Create;
  try
    if (FInfo.P <> nil) and (FAbbrev.P <> nil) then
      ScanCUs(StmtMap);

    // run every line program once to get sequence bounds
    RngCount := 0;
    LU := 0;
    Off := 0;
    while (FLine.P <> nil) and (Off < FLine.Size) do
    begin
      if not StmtMap.TryGetValue(Off, CUIdx) then CUIdx := -1;
      if LU = Length(FLUOffsets) then SetLength(FLUOffsets, Max(256, LU * 2));
      FLUOffsets[LU] := Off;
      Next := ParseLineUnit(Off, LU, CUIdx, nil, FRanges, RngCount);
      Inc(LU);
      if Next <= Off then Break;
      Off := Next;
    end;
    SetLength(FLUOffsets, LU);
  finally
    StmtMap.Free;
  end;

  if RngCount > 1 then
  TArray.Sort<TAddrRange>(FRanges, TComparer<TAddrRange>.Construct(
    function(const L, R: TAddrRange): Integer
    begin
      if L.Lo < R.Lo then Result := -1
      else if L.Lo > R.Lo then Result := 1
      else Result := 0;
    end), 0, RngCount);

  // merge neighbouring sequences of the same unit (Delphi 12 emits one per routine)
  N := 0;
  for i := 0 to RngCount - 1 do
    if (N > 0) and (FRanges[N - 1].LU = FRanges[i].LU) and
       (FRanges[i].Lo <= FRanges[N - 1].Hi + 16) then
    begin
      if FRanges[i].Hi > FRanges[N - 1].Hi then FRanges[N - 1].Hi := FRanges[i].Hi;
    end
    else
    begin
      FRanges[N] := FRanges[i];
      Inc(N);
    end;
  SetLength(FRanges, N);

  SetLength(FLineTabs, Length(FLUOffsets));
  SetLength(FFuncTabs, Length(FCUs));
end;

function TDwarfModule.EnsureIndex: Boolean;
begin
  if FState = 0 then
  begin
    TMonitor.Enter(Self);
    try
      if FState = 0 then
      try
        BuildIndex;
        TInterlocked.Exchange(FState, 1);
      except
        on E: TObject do
        begin
          FError := DwarfReportError('DWARF index of ' + FPath, E);
          TInterlocked.Exchange(FState, 2);
          if DwarfRaiseErrors then raise;
        end;
      end;
    finally
      TMonitor.Exit(Self);
    end;
  end;
  Result := FState = 1;
end;

function TDwarfModule.FindRange(A: UInt64): Integer;
var L, H, M: Integer;
begin
  L := 0; H := High(FRanges);
  while L <= H do
  begin
    M := (L + H) shr 1;
    if FRanges[M].Lo <= A then L := M + 1 else H := M - 1;
  end;
  if (H >= 0) and (A < FRanges[H].Hi) then Result := H else Result := -1;
end;

procedure TDwarfModule.ReadDieRanges(const CU: TCUInfo; const V: TAttrVal;
  const Name: string; Tab: TFuncTable);
var
  R: TRd;
  Off, Base, A, B, MaxA, OffSz, Pos: UInt64;
  Kind: Byte;
begin
  if CU.Version < 5 then
  begin
    if V.U >= FRangesS.Size then Exit;
    R.P := FRangesS.P + V.U;
    R.E := FRangesS.P + FRangesS.Size;
    if CU.AddrSize = 4 then MaxA := $FFFFFFFF else MaxA := High(UInt64);
    Base := CU.LowPC;
    while R.P < R.E do
    begin
      A := R.UN(CU.AddrSize);
      B := R.UN(CU.AddrSize);
      if (A = 0) and (B = 0) then Break;
      if A = MaxA then Base := B
      else if B > A then Tab.Add(Base + A, Base + B, Name);
    end;
    Exit;
  end;

  if V.Form = DW_FORM_rnglistx then
  begin
    if CU.Is64 then OffSz := 8 else OffSz := 4;
    Pos := CU.RngBase + V.U * OffSz;
    if Pos + OffSz > FRngLists.Size then Exit;
    if OffSz = 8 then Off := PUInt64(FRngLists.P + Pos)^ else Off := PCardinal(FRngLists.P + Pos)^;
    Off := CU.RngBase + Off;
  end
  else
    Off := V.U;
  if Off >= FRngLists.Size then Exit;
  R.P := FRngLists.P + Off;
  R.E := FRngLists.P + FRngLists.Size;
  Base := CU.LowPC;
  while R.P < R.E do
  begin
    A := 0; B := 0;
    Kind := R.U8;
    case Kind of
      DW_RLE_end_of_list:   Break;
      DW_RLE_base_addressx: Base := AddrX(CU, R.ULEB);
      DW_RLE_startx_endx:   begin A := AddrX(CU, R.ULEB); B := AddrX(CU, R.ULEB); end;
      DW_RLE_startx_length: begin A := AddrX(CU, R.ULEB); B := A + R.ULEB; end;
      DW_RLE_offset_pair:   begin A := Base + R.ULEB; B := Base + R.ULEB; end;
      DW_RLE_base_address:  Base := R.UN(CU.AddrSize);
      DW_RLE_start_end:     begin A := R.UN(CU.AddrSize); B := R.UN(CU.AddrSize); end;
      DW_RLE_start_length:  begin A := R.UN(CU.AddrSize); B := A + R.ULEB; end;
    else
      Break;
    end;
    if (Kind in [DW_RLE_startx_endx, DW_RLE_startx_length, DW_RLE_offset_pair,
                 DW_RLE_start_end, DW_RLE_start_length]) and (B > A) then
      Tab.Add(A, B, Name);
  end;
end;

function TDwarfModule.BuildFuncTable(CUIdx: Integer): TFuncTable;
type
  TSub = record
    Name: string;
    Ref: UInt64;
    HasRef: Boolean;
    FirstRange, RangeCount: Integer;
  end;
var
  CU: TCUInfo;
  T: TAbbrevTable;
  R: TRd;
  Scope: TArray<string>;
  Subs: TArray<TSub>;
  NSub, Depth, Ab, i, j: Integer;
  SubMap: TDictionary<UInt64, Integer>;
  DieOff, Code, Lo, Hi: UInt64;
  V, NameV, LinkV, LowV, HighV, RngV, RefV: TAttrVal;
  HasName, HasLink, HasLow, HasHigh, HasRng, HasRef, Bad: Boolean;
  Tag: Cardinal;
  NameP: PAnsiChar;
  Parent, Own: string;

  function ResolveName(Idx, Hops: Integer): string;
  var Tgt: Integer;
  begin
    Result := Subs[Idx].Name;
    if (Result = '') and Subs[Idx].HasRef and (Hops < 5) and
       SubMap.TryGetValue(Subs[Idx].Ref, Tgt) and (Tgt <> Idx) then
    begin
      Result := ResolveName(Tgt, Hops + 1);
      Subs[Idx].Name := Result;
    end;
  end;

begin
  Result := TFuncTable.Create;
  CU := FCUs[CUIdx];
  ParseAbbrevs(CU.AbbrevOff, T);
  if Length(T.Decls) = 0 then Exit;

  SubMap := TDictionary<UInt64, Integer>.Create;
  try
    NSub := 0;
    SetLength(Scope, 64);
    R.P := FInfo.P + CU.DieOff;
    R.E := FInfo.P + CU.UnitEnd;
    Depth := 0;
    while R.P < R.E do
    begin
      DieOff := NativeUInt(R.P - FInfo.P);
      Code := R.ULEB;
      if Code = 0 then
      begin
        Dec(Depth);
        if Depth <= 0 then Break;
        Continue;
      end;
      Ab := T.Find(Code);
      if Ab < 0 then Break;

      HasName := False; HasLink := False; HasLow := False; HasHigh := False;
      HasRng := False; HasRef := False; Bad := False;
      for i := T.Decls[Ab].First to T.Decls[Ab].First + T.Decls[Ab].Count - 1 do
      begin
        if not ReadForm(R, T.Attrs[i].Form, CU, T.Attrs[i].ImplConst, V) then
        begin
          Bad := True;
          Break;
        end;
        case T.Attrs[i].Name of
          DW_AT_name:            begin NameV := V; HasName := True; end;
          DW_AT_linkage_name,
          DW_AT_MIPS_linkage_name: begin LinkV := V; HasLink := True; end;
          DW_AT_low_pc:          begin LowV := V; HasLow := True; end;
          DW_AT_high_pc:         begin HighV := V; HasHigh := True; end;
          DW_AT_ranges:          begin RngV := V; HasRng := True; end;
          DW_AT_specification,
          DW_AT_abstract_origin:
            begin
              case V.Form of
                DW_FORM_ref1, DW_FORM_ref2, DW_FORM_ref4, DW_FORM_ref8, DW_FORM_ref_udata:
                  begin RefV := V; RefV.U := CU.InfoOff + V.U; HasRef := True; end;
                DW_FORM_ref_addr:
                  begin RefV := V; HasRef := True; end;
              end;
            end;
        end;
      end;
      if Bad then Break;

      if Depth >= Length(Scope) then SetLength(Scope, Depth * 2);
      if Depth > 0 then Parent := Scope[Depth - 1] else Parent := '';
      Own := Parent;
      Tag := T.Decls[Ab].Tag;

      case Tag of
        DW_TAG_subprogram:
          begin
            if NSub = Length(Subs) then SetLength(Subs, Max(64, NSub * 2));
            Subs[NSub].Name := '';
            Subs[NSub].HasRef := HasRef;
            if HasRef then Subs[NSub].Ref := RefV.U;
            NameP := nil;
            if HasName then NameP := FormStr(NameV, CU);
            if NameP <> nil then
              Subs[NSub].Name := JoinName(Parent, NameP)
            else
            begin
              if HasRef then
                Subs[NSub].Name := ResolveName(NSub, 0); // target is usually already seen
              if (Subs[NSub].Name = '') and HasLink and (FormStr(LinkV, CU) <> nil) then
                Subs[NSub].Name := Demangle(FormStr(LinkV, CU));
            end;
            SubMap.AddOrSetValue(DieOff, NSub);

            Subs[NSub].FirstRange := Result.Count;
            if HasLow and HasHigh then
            begin
              Lo := FormAddr(LowV, CU);
              case HighV.Form of
                DW_FORM_addr, DW_FORM_addrx, DW_FORM_addrx1, DW_FORM_addrx2,
                DW_FORM_addrx3, DW_FORM_addrx4, DW_FORM_GNU_addr_index:
                  Hi := FormAddr(HighV, CU);
              else
                Hi := Lo + HighV.U; // DWARF 4+: high_pc is length
              end;
              if (Lo <> 0) and (Hi > Lo) then Result.Add(Lo, Hi, '');
            end
            else if HasRng then
              ReadDieRanges(CU, RngV, '', Result);
            Subs[NSub].RangeCount := Result.Count - Subs[NSub].FirstRange;
            if Subs[NSub].Name <> '' then Own := Subs[NSub].Name;
            Inc(NSub);
          end;
        DW_TAG_structure_type, DW_TAG_class_type, DW_TAG_union_type,
        DW_TAG_namespace, DW_TAG_module, DW_TAG_interface_type:
          if HasName then Own := JoinName(Parent, FormStr(NameV, CU));
      end;

      Scope[Depth] := Own;
      if T.Decls[Ab].HasChildren then Inc(Depth);
    end;

    // late resolution (specification declared after the definition, etc.)
    for i := 0 to NSub - 1 do
    begin
      ResolveName(i, 0);
      for j := Subs[i].FirstRange to Subs[i].FirstRange + Subs[i].RangeCount - 1 do
        Result.Ranges[j].Name := Subs[i].Name;
    end;
  finally
    SubMap.Free;
  end;
  SetLength(Result.Ranges, Result.Count);
end;

function TDwarfModule.GetLineTab(LU: Integer; out Temp: Boolean): TLineTable;
var
  T, Old: TLineTable;
  Dummy: TArray<TAddrRange>;
  DummyCnt: Integer;
  Sz: Int64;
begin
  Temp := False;
  Result := FLineTabs[LU];
  if Result <> nil then Exit;
  T := TLineTable.Create;
  DummyCnt := 0;
  ParseLineUnit(FLUOffsets[LU], LU, -1, T, Dummy, DummyCnt);
  T.Finish;
  Sz := T.MemSize;
  if TInterlocked.Add(FCacheBytes, Sz) > DwarfCacheLimit then
  begin
    TInterlocked.Add(FCacheBytes, -Sz);
    Temp := True; // over the budget: use once and free
    Exit(T);
  end;
  Old := TInterlocked.CompareExchange<TLineTable>(FLineTabs[LU], T, nil);
  if Old <> nil then
  begin
    TInterlocked.Add(FCacheBytes, -Sz);
    T.Free;
    Result := Old;
  end
  else
    Result := T;
end;

function TDwarfModule.GetFuncTab(CU: Integer; out Temp: Boolean): TFuncTable;
var
  T, Old: TFuncTable;
  Sz: Int64;
begin
  Temp := False;
  Result := FFuncTabs[CU];
  if Result <> nil then Exit;
  T := BuildFuncTable(CU);
  Sz := T.MemSize;
  if TInterlocked.Add(FCacheBytes, Sz) > DwarfCacheLimit then
  begin
    TInterlocked.Add(FCacheBytes, -Sz);
    Temp := True;
    Exit(T);
  end;
  Old := TInterlocked.CompareExchange<TFuncTable>(FFuncTabs[CU], T, nil);
  if Old <> nil then
  begin
    TInterlocked.Add(FCacheBytes, -Sz);
    T.Free;
    Result := Old;
  end
  else
    Result := T;
end;

function TDwarfModule.GetSymTab: TSymTable;
var
  T, Old: TSymTable;
  Sym: PElf64Sym;
  Cnt, i, N: Integer;
begin
  Result := FSymCache;
  if (Result <> nil) or (FSymSect.P = nil) or (FStrSect.P = nil) then Exit;
  T := TSymTable.Create;
  Cnt := FSymSect.Size div SizeOf(TElf64Sym);
  SetLength(T.Syms, Cnt);
  N := 0;
  Sym := PElf64Sym(FSymSect.P);
  for i := 0 to Cnt - 1 do
  begin
    if ((Sym[i].st_info and $F) = 2 {STT_FUNC}) and (Sym[i].st_value <> 0) and
       (Sym[i].st_shndx <> 0) and (Sym[i].st_name < FStrSect.Size) then
    begin
      T.Syms[N].Value := Sym[i].st_value;
      T.Syms[N].Size := Sym[i].st_size;
      T.Syms[N].Name := PAnsiChar(FStrSect.P + Sym[i].st_name);
      Inc(N);
    end;
  end;
  SetLength(T.Syms, N);
  if N > 1 then
  TArray.Sort<TSym>(T.Syms, TComparer<TSym>.Construct(
    function(const L, R: TSym): Integer
    begin
      if L.Value < R.Value then Result := -1
      else if L.Value > R.Value then Result := 1
      else Result := 0;
    end));
  Old := TInterlocked.CompareExchange<TSymTable>(FSymCache, T, nil);
  if Old <> nil then
  begin
    T.Free;
    Result := Old;
  end
  else
    Result := T;
end;

procedure TDwarfModule.Prefetch(A: UInt64);
var Ri: Integer; Temp: Boolean; LT: TLineTable; FT: TFuncTable;
begin
  Ri := FindRange(A);
  if Ri < 0 then Exit;
  LT := GetLineTab(FRanges[Ri].LU, Temp);
  if Temp then LT.Free;
  if DwarfShowFuncName and (FRanges[Ri].CU >= 0) then
  begin
    FT := GetFuncTab(FRanges[Ri].CU, Temp);
    if Temp then FT.Free;
  end;
end;

function TDwarfModule.Resolve(A: UInt64; out Func, FileName: string;
  out Line, FuncLine: Integer): Boolean;
var
  Ri, L2: Integer;
  TempL, TempF: Boolean;
  LT: TLineTable;
  FT: TFuncTable;
  FileP, F2: PAnsiChar;
  ST: TSymTable;
  Lo: UInt64;
begin
  Func := ''; FileName := ''; Line := 0; FuncLine := 0;
  Ri := FindRange(A);
  if Ri >= 0 then
  begin
    LT := GetLineTab(FRanges[Ri].LU, TempL);
    try
      if LT.Find(A, Line, FileP) then FileName := BaseName(FileP);
      if DwarfShowFuncName and (FRanges[Ri].CU >= 0) then
      begin
        FT := GetFuncTab(FRanges[Ri].CU, TempF);
        try
          Func := FT.Find(A, Lo);
          // first line of the routine -> "Line[offset]" like EurekaLog
          if (Func <> '') and (Lo <> 0) and LT.Find(Lo, L2, F2) and (L2 > 0) and (L2 <= Line) then
            FuncLine := L2;
        finally
          if TempF then FT.Free;
        end;
      end;
    finally
      if TempL then LT.Free;
    end;
  end;
  if DwarfShowFuncName and (Func = '') then
  begin
    ST := GetSymTab;
    if ST <> nil then Func := Demangle(ST.Find(A));
  end;
  Result := (Func <> '') or (FileName <> '');
end;

{ --------------------------------------------------------- module list --- }

type
  TModLoc = record
    Addr: UInt64;
    Found, IsMain: Boolean;
    Bias, Start: UInt64;
    Name: string;
  end;
  PModLoc = ^TModLoc;

function FindModCb(Info: Pdl_phdr_info; Size: NativeUInt; Data: Pointer): Integer; cdecl;
var
  L: PModLoc;
  Ph: PElf64Phdr;
  i, k: Integer;
  Lo: UInt64;
begin
  Result := 0;
  L := Data;
  Ph := Info.dlpi_phdr;
  for i := 0 to Integer(Info.dlpi_phnum) - 1 do
  begin
    if Ph[i].p_type = PT_LOAD then
    begin
      Lo := Info.dlpi_addr + Ph[i].p_vaddr;
      if (L.Addr >= Lo) and (L.Addr < Lo + Ph[i].p_memsz) then
      begin
        L.Found := True;
        L.Start := High(UInt64);
        for k := 0 to Integer(Info.dlpi_phnum) - 1 do
          if (Ph[k].p_type = PT_LOAD) and (Info.dlpi_addr + Ph[k].p_vaddr < L.Start) then
            L.Start := Info.dlpi_addr + (Ph[k].p_vaddr and not UInt64($FFF));
        L.Bias := Info.dlpi_addr;
        L.IsMain := (Info.dlpi_name = nil) or (Info.dlpi_name^ = #0);
        if not L.IsMain then L.Name := UTF8ToString(Info.dlpi_name);
        Exit(1);
      end;
    end;
  end;
end;

var
  GLock: TObject;
  GModules: TObjectDictionary<string, TDwarfModule>;
  GMainName, GMainPath: string;

function ExePath: string;
var
  Buf: array[0..4095] of AnsiChar;
  N: NativeInt;
  S: UTF8String;
begin
  N := c_readlink('/proc/self/exe', @Buf[0], Length(Buf) - 1);
  if N > 0 then
  begin
    SetString(S, PAnsiChar(@Buf[0]), N);
    Result := UTF8ToString(S);
  end
  else
    Result := ParamStr(0);
end;

function LocateModule(Addr: Pointer; out Loc: TModLoc): Boolean;
begin
  Loc := Default(TModLoc);
  Loc.Addr := UInt64(NativeUInt(Addr));
  c_dl_iterate_phdr(FindModCb, @Loc);
  Result := Loc.Found;
end;

function GetModule(const Loc: TModLoc): TDwarfModule;
var Path: string;
begin
  if Loc.IsMain then Path := '/proc/self/exe' else Path := Loc.Name;
  TMonitor.Enter(GLock);
  try
    if not GModules.TryGetValue(Path, Result) then
    begin
      Result := TDwarfModule.Create(Path);
      GModules.Add(Path, Result);
    end;
  finally
    TMonitor.Exit(GLock);
  end;
end;

function ModuleDisplayName(const Loc: TModLoc): string;
begin
  if Loc.IsMain then Result := GMainName else Result := ExtractFileName(Loc.Name);
end;

function LookupAddr(Addr: Pointer; IsReturnAddr: Boolean; const Loc: TModLoc): UInt64;
begin
  Result := UInt64(NativeUInt(Addr)) - Loc.Bias;
  if IsReturnAddr and (Result > 0) then Dec(Result);
end;

function DwarfResolveFrame(Addr: CodePointer; IsReturnAddr: Boolean;
  out Info: TDwarfFrameInfo): Boolean;
var
  Loc: TModLoc;
  M: TDwarfModule;
  DI: TDlInfo;
begin
  Info := Default(TDwarfFrameInfo);
  Info.Address := Addr;
  Result := False;
  try
    if not LocateModule(Addr, Loc) then Exit;
    Result := True;
    Info.IsMain := Loc.IsMain;
    if Loc.IsMain then Info.ModulePath := GMainPath else Info.ModulePath := Loc.Name;
    Info.ModuleName := ModuleDisplayName(Loc);
    Info.ModuleBase := Loc.Start;
    Info.Offset := UInt64(NativeUInt(Addr)) - Loc.Start;
    Info.LinkAddress := UInt64(NativeUInt(Addr)) - Loc.Bias;
    M := GetModule(Loc);
    if M.EnsureIndex then
      Info.HasDebugInfo := M.Resolve(LookupAddr(Addr, IsReturnAddr, Loc),
        Info.FuncName, Info.FileName, Info.Line, Info.FuncLine)
    else if M.Error <> '' then
      Info.Error := M.Error;
    if (not Info.HasDebugInfo) and DwarfShowFuncName then
    begin
      // no debug info / symbols: ask the dynamic linker (exported symbols only)
      DI := Default(TDlInfo);
      if (c_dladdr(Addr, DI) <> 0) and (DI.dli_sname <> nil) then
        Info.FuncName := Demangle(DI.dli_sname) + '+$' +
          IntToHex(Int64(NativeUInt(Addr) - NativeUInt(DI.dli_saddr)), 1);
    end;
  except
    on E: TObject do
    begin
      Info.Error := DwarfReportError('Resolve $' + IntToHex(Int64(NativeUInt(Addr)), 16), E);
      if DwarfRaiseErrors then raise;
    end;
  end;
end;

procedure DwarfSplitName(const FuncName, FileName: string;
  out UnitName, ClassName, ProcName: string);
var
  Rest: string;
  P: Integer;
begin
  UnitName := ChangeFileExt(FileName, '');
  if SameText(ExtractFileExt(FileName), '.inc') then UnitName := '';
  ClassName := '';
  Rest := FuncName;
  if (UnitName <> '') and (Length(Rest) > Length(UnitName)) and
     SameText(Copy(Rest, 1, Length(UnitName) + 1), UnitName + '.') then
    Delete(Rest, 1, Length(UnitName) + 1);
  // generic parameters may contain dots: look for the first dot outside <>
  P := 1;
  while P <= Length(Rest) do
  begin
    if Rest[P] = '<' then
    begin
      while (P <= Length(Rest)) and (Rest[P] <> '>') do Inc(P);
    end
    else if Rest[P] = '.' then Break;
    Inc(P);
  end;
  if (P < Length(Rest)) and (P > 1) then
  begin
    ClassName := Copy(Rest, 1, P - 1);
    ProcName := Copy(Rest, P + 1, MaxInt);
  end
  else
    ProcName := Rest;
end;

function DwarfBackTraceStr(Addr: CodePointer; IsReturnAddr: Boolean): string;
var
  Info: TDwarfFrameInfo;
begin
  Result := '$' + IntToHex(Int64(NativeUInt(Addr)), 16);
  if not DwarfResolveFrame(Addr, IsReturnAddr, Info) then Exit;
  if Info.FuncName <> '' then Result := Result + ' ' + Info.FuncName;
  if Info.FileName <> '' then
  begin
    if Info.Line > 0 then
      Result := Result + ' line ' + IntToStr(Info.Line) + ' of ' + Info.FileName
    else
      Result := Result + ' of ' + Info.FileName;
  end;
  if DwarfAlwaysShowModule or not Info.IsMain then
    Result := Result + ' [' + Info.ModuleName + ']';
  if Info.Error <> '' then
    Result := Result + ' <error: ' + Info.Error + '>';
end;

function DwarfResolveList(const Addrs: array of CodePointer;
  IsReturnAddr: Boolean): TArray<string>;
type
  TJob = record
    M: TDwarfModule;
    A: UInt64;
  end;
var
  Jobs: TArray<TJob>;
  i, N: Integer;
  Loc: TModLoc;
  M: TDwarfModule;
begin
  SetLength(Result, Length(Addrs));
  {$IFDEF DWARF_PARALLEL}
  // stage 1: cheap locating; stage 2: build missing tables in parallel
  try
    SetLength(Jobs, Length(Addrs));
    N := 0;
    for i := 0 to High(Addrs) do
      if LocateModule(Addrs[i], Loc) then
      begin
        M := GetModule(Loc);
        if M.EnsureIndex then
        begin
          Jobs[N].M := M;
          Jobs[N].A := LookupAddr(Addrs[i], IsReturnAddr, Loc);
          Inc(N);
        end;
      end;
    if N > 1 then
      TParallel.For(0, N - 1,
        procedure(Idx: Integer)
        begin
          Jobs[Idx].M.Prefetch(Jobs[Idx].A);
        end);
  except
    // prefetch is an optimisation only: frames are resolved again below,
    // each frame then carries its own <error: ...> if the problem persists
    on E: TObject do
    begin
      DwarfReportError('Parallel prefetch', E);
      if DwarfRaiseErrors then raise;
    end;
  end;
  {$ENDIF}
  for i := 0 to High(Addrs) do
    Result[i] := DwarfBackTraceStr(Addrs[i], IsReturnAddr);
end;

function DwarfBackTrace(SkipFrames, MaxFrames: Integer): string;
var
  Buf: array[0..255] of Pointer;
  N, i: Integer;
  A: TArray<CodePointer>;
  L: TArray<string>;
  SB: TStringBuilder;
begin
  if SkipFrames < 0 then SkipFrames := 0;
  N := c_backtrace(@Buf[0], Min(Length(Buf), SkipFrames + MaxFrames));
  if N <= SkipFrames then Exit('');
  SetLength(A, N - SkipFrames);
  for i := SkipFrames to N - 1 do A[i - SkipFrames] := Buf[i];
  L := DwarfResolveList(A, True);
  SB := TStringBuilder.Create;
  try
    for i := 0 to High(L) do SB.Append(L[i]).Append(sLineBreak);
    Result := SB.ToString;
  finally
    SB.Free;
  end;
end;

const
  MaxRawFrames = 128;

type
  PRawStack = ^TRawStack;
  TRawStack = record
    Count: Integer;
    Frames: array[0..MaxRawFrames - 1] of Pointer;
  end;

{ captures the stack and cuts everything above ExceptAddr }
procedure CaptureFrom(ExceptAddr: Pointer; MaxFrames: Integer; var R: TRawStack);
var
  Buf: array[0..255] of Pointer;
  N, S, i: Integer;
  Loc: TModLoc;
begin
  R.Count := 0;
  if MaxFrames > MaxRawFrames then MaxFrames := MaxRawFrames;
  N := c_backtrace(@Buf[0], Length(Buf));
  S := -1;
  if ExceptAddr <> nil then
    for i := 0 to N - 1 do
      // call address or return address of the raising instruction
      if (NativeUInt(Buf[i]) >= NativeUInt(ExceptAddr)) and
         (NativeUInt(Buf[i]) - NativeUInt(ExceptAddr) <= 16) then
      begin
        S := i;
        Break;
      end;
  if S < 0 then
  begin
    // not found: exception address first (only if it is a real code address -
    // P.ExceptionAddress on Linux may contain garbage like $8), then the current stack
    if (ExceptAddr <> nil) and LocateModule(ExceptAddr, Loc) then
    begin
      R.Frames[0] := ExceptAddr;
      R.Count := 1;
    end;
    S := 2; // skip CaptureFrom and its caller
  end;
  for i := S to N - 1 do
  begin
    if R.Count >= MaxFrames then Break;
    R.Frames[R.Count] := Buf[i];
    Inc(R.Count);
  end;
end;

function RawToString(const R: TRawStack): string;
var
  L: TArray<string>;
  SB: TStringBuilder;
  i: Integer;
begin
  Result := '';
  if R.Count <= 0 then Exit;
  L := DwarfResolveList(Slice(R.Frames, R.Count), True);
  SB := TStringBuilder.Create;
  try
    for i := 0 to High(L) do SB.Append(L[i]).Append(sLineBreak);
    Result := SB.ToString;
  finally
    SB.Free;
  end;
end;

{ raw addresses without resolving - always possible }
function RawAddrs(const R: TRawStack): string;
var i: Integer;
begin
  Result := '';
  for i := 0 to Min(R.Count, MaxRawFrames) - 1 do
    Result := Result + '$' + IntToHex(Int64(NativeUInt(R.Frames[i])), 16) + sLineBreak;
end;

function DwarfExceptionBackTrace(ExceptAddr: Pointer; MaxFrames: Integer): string;
var R: TRawStack;
begin
  R.Count := 0;
  try
    CaptureFrom(ExceptAddr, MaxFrames, R);
    Result := RawToString(R);
  except
    on E: TObject do
    begin
      Result := '<stack trace failed: ' + DwarfReportError('DwarfExceptionBackTrace', E) + '>' +
        sLineBreak + RawAddrs(R);
      if DwarfRaiseErrors then raise;
    end;
  end;
end;

function HookGetStackInfo(P: PExceptionRecord): Pointer;
var R: PRawStack; A: Pointer;
begin
  // only raw addresses here: nothing that can realistically fail except GetMem
  A := nil;
  if P <> nil then A := P^.ExceptionAddress;
  GetMem(R, SizeOf(TRawStack));
  CaptureFrom(A, MaxRawFrames, R^);
  Result := R;
end;

function HookGetStackString(Info: Pointer): string;
begin
  Result := '';
  if Info <> nil then
  try
    Result := RawToString(PRawStack(Info)^);
  except
    on E: TObject do
    begin
      Result := '<stack trace failed: ' + DwarfReportError('E.StackTrace', E) + '>' +
        sLineBreak + RawAddrs(PRawStack(Info)^);
      if DwarfRaiseErrors then raise;
    end;
  end;
end;

procedure HookCleanUp(Info: Pointer);
begin
  if Info <> nil then FreeMem(Info);
end;

procedure DwarfInstallExceptionHook;
begin
  Exception.GetExceptionStackInfoProc := HookGetStackInfo;
  Exception.GetStackInfoStringProc := HookGetStackString;
  Exception.CleanUpStackInfoProc := HookCleanUp;
end;

procedure DwarfWarmUp;
var Loc: TModLoc;
begin
  try
    if LocateModule(@DwarfWarmUp, Loc) then GetModule(Loc).EnsureIndex;
  except
    on E: TObject do
    begin
      DwarfReportError('DwarfWarmUp', E);
      if DwarfRaiseErrors then raise;
    end;
  end;
end;

initialization
  GLock := TObject.Create;
  GModules := TObjectDictionary<string, TDwarfModule>.Create([doOwnsValues]);
  GMainPath := ExePath;
  GMainName := ExtractFileName(GMainPath);

finalization
  GModules.Free;
  GLock.Free;

end.
