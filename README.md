# ATIRubyExtract
Python tool that parses proprietary ATI Sushi 2.0 .so2 3D tech demo mesh files and extracts them into .obj files.
Tested on DoubleCross tech demo.
### Usage:
In the tech demo you wish to extract files for, rename "Sushi.ati" to "Sushi.zip" and extract it.
Place the script in the same directory as your .so2 files ("Objects" in DoubleCross) and run:

`python ATIRubyExtract.py`

It will automatically parse the models and output extracted .obj submesh files into a new folder.
