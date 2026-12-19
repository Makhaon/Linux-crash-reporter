# Linux-crash-reporter
Two modules that could create report on any crash in your Linux binary. Report contains stack trace and some additional information.
Just add modules in the uses clause, all other things will be done automatically.
Stack traces are made with help of the DWARF code in the binary file. Therefor is needed to enable Debug configuration while you build your application.
DWARF 2..5 are supported that's why module should work on any Delphi wich support Linux compiling.
If you have any isses with modules please create new Issue wtih a proper description of the problem, ideally with test issued example.
In the test.txt file you can see result of working of code.
