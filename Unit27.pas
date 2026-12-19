unit Unit27;

interface

uses
  System.SysUtils, System.Types, System.UITypes, System.Classes, System.Variants,
  FMX.Types, FMX.Controls, FMX.Forms, FMX.Graphics, FMX.Dialogs,
  DwarfLineInfo, LinuxStackTrace, FMX.Controls.Presentation, FMX.StdCtrls;

type
  TForm27 = class(TForm)
    Button1: TButton;
    procedure Button1Click(Sender: TObject);
    procedure FormCreate(Sender: TObject);
  private
    { Private declarations }
  public
    { Public declarations }
  end;

var
  Form27: TForm27;

implementation

{$R *.fmx}

procedure TForm27.Button1Click(Sender: TObject);
begin
 raise Exception.Create('Error Message!');
end;

procedure TForm27.FormCreate(Sender: TObject);
begin
 //PrgVersion := ItfVersion;
 //LogDir := PathHolder.LogDir;
end;

end.
