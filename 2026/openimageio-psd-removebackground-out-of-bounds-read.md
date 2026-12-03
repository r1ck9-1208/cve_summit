# openimageio-psd-removebackground-out-of-bounds-read

| Field | Value |
|---|---|
| Vendor | Academy Software Foundation / OpenImageIO project |
| Product | OpenImageIO |
| Affected version | commit `e84e19e2062e1b2130ded2c8c99cbe3f49d3ca7d` (3.3.0.0dev, 2026-11-22) |
| Component | `src/psd.imageio/psdinput.cpp` — `PSDInput::removeBackground<T>()` |
| Vulnerability type | CWE-125: Out-of-bounds Read |
| Discovered | 2026-11-30 |
| Reported at | [pending: coordinated disclosure] |
| Fix commit | [unfixed] no matching issue/PR/commit; #5089/#5457/#5348 and CVE-2026-63420/63635 do not cover it |

## Summary

OpenImageIO's PSD reader calls `removeBackground<T>()` to remove the background color from premultiplied-alpha images when the composite layer has alpha. `m_background_color` is a fixed `float[4]` (`psdinput.cpp:220`), but the inner loop in `removeBackground()` is `for (int c = 0; c < nchannels; c++)`, where `nchannels` comes directly from the PSD header and may exceed 4 (PSD supports many channels). With `nchannels > 4`, `background[c]` reads past the end of the `PSDInput` object for `c >= 4` (g02 float instantiation, g03 uint8 instantiation). `oiiotool --stats` on a crafted PSD triggers it.

## Affected versions

Affected: commit `e84e19e2062e1b2130ded2c8c99cbe3f49d3ca7d` (2026-11-22, 3.3.0.0dev). Searches for `removeBackground`/`background_to_assocalpha` found no issue/PR; the 2026 PSD fixes #5089, #5457 and #5348 (`3aab3be7`) do not touch this function; CVE-2026-63420 (indexed transparency) and CVE-2026-63635 (RawColor invalid color_mode) have different root causes. Source inspection shows the same `m_background_color[4]` / `removeBackground<T>()` code in `dev-3.2` and `dev-3.1`; the PoC was not re-run on those branches. Verified on Ubuntu 22.04.5 LTS x86_64 with AFL++ afl-clang-fast 14.0.0 and AddressSanitizer.

## Reproduction

### Build

The analysis used the prebuilt AFL++/AddressSanitizer binary from the BATCH3 fuzzing
campaign (built at the pinned commit on Ubuntu 22.04.5 LTS x86_64 with AFL++ 5.04a `afl-clang-fast`
14.0.0, `-O1 -g -fno-omit-frame-pointer`, `AFL_USE_ASAN=1`). The delivered
`oiiotool.tar.xz` contains this exact binary; no rebuild is required. The recorded build
configuration and the binary hash are listed in `poc/meta.txt` and
`poc/SHA256SUMS.txt`.

### Run

```bash
cd cnvd
export ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:allocator_may_return_null=1
tar -xJf oiiotool.tar.xz
chmod +x oiiotool
./oiiotool --version
./oiiotool --stats poc.orig
./oiiotool --stats clean.psd
```

![Trigger terminal, ASan report visible](images/openimageio-psd-removebackground-heap-overflow-02-trigger.png)

### Sanitizer output

```text
==2102965==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x618000004bd0 at pc 0x55f7f2dc0eba bp 0x7ffdcc10b1d0 sp 0x7ffdcc10b1c8
READ of size 4 at 0x618000004bd0 thread T0
    #0 0x55f7f2dc0eb9 in void OpenImageIO::v3_3_0::PSDInput::removeBackground<float>(float*, int, int, int, float const*) const /lh/OpenImageIO/src/src/psd.imageio/psdinput.cpp:338:56
    #1 0x55f7f2dc0eb9 in OpenImageIO::v3_3_0::PSDInput::background_to_assocalpha(int, void*, int, int, OpenImageIO::v3_1::TypeDesc) const /lh/OpenImageIO/src/src/psd.imageio/psdinput.cpp:729:9
    #2 0x55f7f2dc451c in OpenImageIO::v3_3_0::PSDInput::read_native_scanline(int, int, int, int, void*) /lh/OpenImageIO/src/src/psd.imageio/psdinput.cpp:932:17
    #3 0x55f7f2909074 in OpenImageIO::v3_1::ImageInput::read_native_scanlines(int, int, int, int, int, void*) /lh/OpenImageIO/src/src/libOpenImageIO/imageinput.cpp:560:19
    #4 0x55f7f290aaa7 in OpenImageIO::v3_1::ImageInput::read_native_scanlines(int, int, int, int, OpenImageIO::v3_1::span<std::byte, 18446744073709551615ul>) /lh/OpenImageIO/src/src/libOpenImageIO/imageinput.cpp:634:12
    #5 0x55f7f29075e8 in OpenImageIO::v3_1::ImageInput::read_scanlines(int, int, int, int, int, int, int, OpenImageIO::v3_1::TypeDesc, void*, long, long) /lh/OpenImageIO/src/src/libOpenImageIO/imageinput.cpp:475:20
    #6 0x55f7f291887e in OpenImageIO::v3_1::ImageInput::read_image(int, int, int, int, OpenImageIO::v3_1::TypeDesc, void*, long, long, long, bool (*)(void*, float), void*) /lh/OpenImageIO/src/src/libOpenImageIO/imageinput.cpp:1259:23
    #7 0x55f7f2785390 in OpenImageIO::v3_1::ImageBufImpl::read(int, int, int, int, bool, OpenImageIO::v3_1::TypeDesc, bool (*)(void*, float), void*, OpenImageIO::v3_3_0::DoLock) /lh/OpenImageIO/src/src/libOpenImageIO/imagebuf.cpp:1485:27
    #8 0x55f7f27963b4 in OpenImageIO::v3_1::ImageBuf::read(int, int, bool, OpenImageIO::v3_1::TypeDesc, bool (*)(void*, float), void*) /lh/OpenImageIO/src/src/libOpenImageIO/imagebuf.cpp:1548:20
    #9 0x55f7f1c12c93 in read_input(OpenImageIO::v3_3_0::OiioTool::Oiiotool&, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > const&, OpenImageIO::v3_1::ImageBuf&, int, int) /lh/OpenImageIO/src/src/oiiotool/printinfo.cpp:235:20
    #10 0x55f7f1c12c93 in OpenImageIO::v3_3_0::OiioTool::print_stats(std::ostream&, OpenImageIO::v3_3_0::OiioTool::Oiiotool&, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > const&, int, int, OpenImageIO::v3_1::basic_string_view<char, std::char_traits<char> >, OpenImageIO::v3_1::ROI) /lh/OpenImageIO/src/src/oiiotool/printinfo.cpp:249:10
    #11 0x55f7f1c1f2a6 in print_info_subimage(std::ostream&, OpenImageIO::v3_3_0::OiioTool::Oiiotool&, int, int, int, OpenImageIO::v3_1::ImageSpec const&, OpenImageIO::v3_3_0::OiioTool::ImageRec*, OpenImageIO::v3_1::ImageInput*, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > const&, OpenImageIO::v3_3_0::pvt::print_info_options const&, std::__cxx11::basic_regex<char, std::__cxx11::regex_traits<char> >&, std::__cxx11::basic_regex<char, std::__cxx11::regex_traits<char> >&, OpenImageIO::v3_1::ImageSpec::SerialFormat, OpenImageIO::v3_1::ImageSpec::SerialVerbose) /lh/OpenImageIO/src/src/oiiotool/printinfo.cpp:463:17
    #12 0x55f7f1c23698 in OpenImageIO::v3_3_0::OiioTool::print_info(std::ostream&, OpenImageIO::v3_3_0::OiioTool::Oiiotool&, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > const&, OpenImageIO::v3_3_0::pvt::print_info_options const&, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >&) /lh/OpenImageIO/src/src/oiiotool/printinfo.cpp:601:9
    #13 0x55f7f1a547b0 in input_file(OpenImageIO::v3_3_0::OiioTool::Oiiotool&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul>) /lh/OpenImageIO/src/src/oiiotool/oiiotool.cpp:5762:23
    #14 0x55f7f1a4baae in OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74::operator()(OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul>) const /lh/OpenImageIO/src/src/oiiotool/oiiotool.cpp:6965:8
    #15 0x55f7f1a4baae in int std::__invoke_impl<int, OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul> >(std::__invoke_other, OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul>&&) /usr/lib/gcc/x86_64-linux-gnu/11/../../../../include/c++/11/bits/invoke.h:61:14
    #16 0x55f7f1a4baae in std::enable_if<is_invocable_r_v<void, OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul> >, void>::type std::__invoke_r<void, OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul> >(OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul>&&) /usr/lib/gcc/x86_64-linux-gnu/11/../../../../include/c++/11/bits/invoke.h:111:2
    #17 0x55f7f1a4baae in std::_Function_handler<void (OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul>), OpenImageIO::v3_3_0::OiioTool::Oiiotool::getargs(int, char**)::$_74>::_M_invoke(std::_Any_data const&, OpenImageIO::v3_1::span<char const* const, 18446744073709551615ul>&&) /usr/lib/gcc/x86_64-linux-gnu/11/../../../../include/c++/11/bits/std_function.h:290:9
0x618000004bd0 is located 0 bytes to the right of 848-byte region [0x618000004880,0x618000004bd0)
SUMMARY: AddressSanitizer: heap-buffer-overflow /lh/OpenImageIO/src/src/psd.imageio/psdinput.cpp:338:56 in void OpenImageIO::v3_3_0::PSDInput::removeBackground<float>(float*, int, int, int, float const*) const
```

![ASan stack](images/openimageio-psd-removebackground-heap-overflow-03-asan-head.png)
![ASan summary](images/openimageio-psd-removebackground-heap-overflow-04-asan-summary.png)

## Root cause

**Location:** `src/psd.imageio/psdinput.cpp` — `PSDInput::removeBackground<T>()` (`PSDInput::removeBackground<T>()`)

`psdinput.cpp:220` declares:

```cpp
float m_background_color[4];
```

`removeBackground<T>()` (`psdinput.cpp:324-345`):

```cpp
template<class T>
void removeBackground(T* data, int size, int nchannels, int alpha_channel,
                      const float* background) const
{
    ...
    for (; size; --size, data += nchannels)
        for (int c = 0; c < nchannels; c++)
            if (c != alpha_channel) {
                float alpha = data[alpha_channel] * scale;
                float f     = data[c];
                float value = f - (((1.0f - alpha) * background[c]) / scale);
                /* c >= 4: background[c] reads out of bounds */
                ...
            }
}
```

Call chain: `read_native_scanline()` (`psdinput.cpp:932`) -> `background_to_assocalpha()` (`psdinput.cpp:717/729`) -> `removeBackground<T>()`. `nchannels` comes from `spec.nchannels`, derived from the PSD header channel count, and is never compared with 4. ASan reports a 4-byte read past the end of the 848-byte `PSDInput` object. g02/g03 are the same template function and root cause with `T=float`/`T=uint8_t`.

## Impact

Confidentiality: Low (adjacent heap data participates in pixel arithmetic and may influence the output image). Integrity: None. Availability: High (ASan abort; crash without a sanitizer). If OIIO is used by a network service that processes uploaded images, the attack vector can be assessed as AV:N. The local CLI PoC is CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H = 6.1 (Medium); a server-side deployment raises it to 7.1 (High).

## Workaround

Do not process untrusted PSD files with the affected OIIO until fixed. On servers, reject or transcode PSD inputs with more than four channels, and run `oiiotool` in an isolated process.

## Fix

Clamp the loop bound in `removeBackground<T>()` to `min(nchannels, 4)` (the background color has only four components), or reject PSD files with `nchannels > 4` in `background_to_assocalpha()`/`read_native_scanline()`. A more general fix is to allocate `m_background_color` per channel count and validate the channel count when parsing the PSD header.

## References

- Repository: https://github.com/AcademySoftwareFoundation/OpenImageIO
- psdinput.cpp (pinned): https://github.com/AcademySoftwareFoundation/OpenImageIO/blob/e84e19e2062e1b2130ded2c8c99cbe3f49d3ca7d/src/psd.imageio/psdinput.cpp
- CWE-125: https://cwe.mitre.org/data/definitions/125.html

