# RSVtoMP4

1. Open `RSVtoMP4.exe`.
2. Select one good clip copied directly from the camera card. It must use the same camera settings as the damaged recording(s).
3. Select a damaged file or a folder of damaged files.
4. Review the menu and start recovery.

Keep your original recordings until you have checked every recovered file.

## Good clip meaning

A good clip does not require the same lens, for example, it requires the same settings from the Sony Camera as the .rsv recorded clip.

Same settings on a good, working video file:

- Codec (such as XAVC S)
- Bitrate (such as 100M)
- Resolution (such as 1920x1080)
- Frame rate (such as 29.97)
- Bit depth (such as 8 bit)
- Chroma (such as 4:2:0)
- Audio (such as AAC / 48 kHz)

## Troubleshooting

Sometimes the output file is choppy or still corrupt, in that case:

- Try changing the Recovery tooling to use `Classic Tooling`
- Try changing the Final output to use `Codec-Matched Lossy (encode)`

Sometimes when using `Codec-Matched Lossy (encode)` it will fallback to software which is very slow, in that case:

- Try updating your drivers to the latest version, or install them if you haven't already.
- Your computer may have a very old graphics card, try to use `1:1 (stream copy)` instead.

## Command-line use:

```text
RSVtoMP4 --help

RSVtoMP4 [options] <good-file> [damaged-file-or-folder]
```

## You're welcome.