program Project24;

uses
 System.StartUpCopy,
 FMX.Forms,
 System.SysUtils,
// uCommonTypes in '..\Common_Libs_FMX\uCommonTypes.pas',
// MakStrings in '..\Common_Libs_FMX\MakStrings.pas',
 Unit27 in 'Unit27.pas' {Form27};

 {$R *.res}

begin
 Application.Initialize;
 FormatSettings.DateSeparator  := '-';
 FormatSettings.ShortDateFormat := 'yyyy/mm/dd';
 FormatSettings.DecimalSeparator := '.';
 FormatSettings.ShortTimeFormat := 'hh:mm';
 FormatSettings.LongTimeFormat := 'hh:mm:ss';
 Application.CreateForm(TForm27, Form27);
 Application.Run;
end.
