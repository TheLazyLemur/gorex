# Symbols Nerd Font

`SymbolsNerdFont-Regular.ttf` is the font of that name in Nerd Fonts 3.5.1 (`NerdFontsSymbolsOnly.tar.xz`, SHA-256 `01172f37db8543edb102e5cb5c64101c9f4686630804d49b419aa07b23a69996`), changed: it keeps the private use characters only, without U+23FB to U+23FE, U+2630, U+2665, U+26A1, U+276C to U+2771 and U+2B58, which the system's fonts draw. Made with fontTools:

```sh
pyftsubset SymbolsNerdFont-Regular.ttf --unicodes=E000-F8FF,F0000-10FFFF --layout-features='*' --name-IDs='*' --glyph-names --notdef-outline
```

Its icons are of these sets, by the release's README:

| Icon set | Upstream | Licence |
|---|---|---|
| Codicons 0.0.45 | https://github.com/microsoft/vscode-codicons | CC BY 4.0 |
| Devicons 2.17.0 | https://github.com/devicons/devicon | MIT |
| extraglyphs | https://github.com/source-foundry/Hack | MIT |
| Font Awesome 6.5.1 | https://github.com/FortAwesome/Font-Awesome | CC BY 4.0 |
| Font Awesome Extension 0.0.3 | https://github.com/AndreLZGava/font-awesome-extension | MIT |
| Font Logos 1.3.0 | https://github.com/lukas-w/font-logos | Unlicense |
| Material Design Icons (6 October 2022) | https://github.com/Templarian/MaterialDesign-Font | Apache 2.0 |
| Octicons 18.3.0 | https://github.com/primer/octicons | MIT |
| Seti and original | https://github.com/jesseweed/seti-ui | MIT |
| Pomicons 1.001 | https://github.com/gabrielelana/pomicons | OFL 1.1 |
| Powerline Extra 1.200 | https://github.com/ryanoasis/powerline-extra-symbols | MIT |
| Powerline Symbols | https://github.com/powerline/powerline | MIT |
| Power Symbols IEC | https://github.com/jloughry/Unicode | MIT |
| Weather Icons 2.0.10 | https://github.com/erikflowers/weather-icons | OFL 1.1 |

The licence that comes with the font:

The MIT License (MIT)

Copyright (c) 2014 Ryan L McIntyre

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
