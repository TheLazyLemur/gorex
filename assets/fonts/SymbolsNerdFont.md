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

The licences' texts and copyright notices are in `SymbolsNerdFont-LICENSES.txt`.
