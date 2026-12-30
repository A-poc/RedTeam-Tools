---
name: "Keytap"
url: "https://github.com/ggerganov/kbd-audio"
tagline: "Get pressed keyboard keys from typing audio"
order: 4
added: 2023-04-04
---

This is a tool that can guess the pressed keyboard keys from the audio of a computer's microphone.

Keytap2 can also be used to retrieve text from audio snippets of keyboard typing.

**Install: (Build)** 

```
git clone https://github.com/ggerganov/kbd-audio
cd kbd-audio
git submodule update --init
mkdir build && cd build
cmake ..
make
```

**Usage:**

```bash
# Record audio to a raw binary file on disk
./record-full output.kbd [-cN]

# Playback a recording captured via the record-full tool
./play-full input.kbd [-pN]

# Record audio only while typing (Useful for collecting training data for keytap)
./record output.kbd [-cN] [-CN]
```

See full usage documentation [here](https://github.com/ggerganov/kbd-audio#tool-details).

Try the online demo at [https://keytap.ggerganov.com/](https://keytap.ggerganov.com/).

![image](https://user-images.githubusercontent.com/100603074/229649861-728e7ebb-ddb9-4347-9934-dd077d12bb41.png)

*Image used from https://github.com/ggerganov/kbd-audio*
