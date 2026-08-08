#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <io.h>
#include <fcntl.h>

#define APP_VERSION L"1.0.0"
#define PATH_CAP 32768
#define LINE_CAP 32768
#define CMD_CAP 32767
#define CAPTURE_CAP 65536
#define MAX_AUDIO_STREAMS 32
#define AUDIO_SIGNATURE_CAP 512
#ifndef CP_UTF8
#define CP_UTF8 65001
#endif
#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define TOOL_PAYLOAD_BYTES 364831826ULL
#define EMBEDDED_KIT_BYTES 95544880ULL
#define EMBEDDED_LICENSE_BYTES 31180ULL
#define TOOL_SESSION_BYTES (TOOL_PAYLOAD_BYTES + EMBEDDED_KIT_BYTES)
#define BUNDLE_TRAILER_BYTES 64U
#define MARKER_BYTES 128U
#define PATH_SLOTS 20U
#define CUSTOM_UNTRUNC_CAP 4096U
#define MAX_CUSTOM_UNTRUNC_ARGS 32

typedef unsigned long long U64;

typedef struct {
    char codec[32];
    char codec_tag[16];
    char profile[64];
    char pixel_format[64];
    char avg_frame_rate[64];
    char r_frame_rate[64];
    char sample_aspect_ratio[32];
    char color_range[32];
    char color_space[32];
    char color_transfer[32];
    char color_primaries[32];
    char field_order[32];
    int width;
    int height;
    int level;
    int display_rotation;
    int has_display_rotation;
    int unsafe_hdr_metadata;
    int all_intra;
    int all_intra_checked;
    U64 video_bitrate;
    U64 format_bitrate;
    U64 audio_bitrate;
} ProbeInfo;

typedef struct {
    int count;
    char signature[MAX_AUDIO_STREAMS][AUDIO_SIGNATURE_CAP];
} AudioInfo;

typedef struct {
    DWORD volume_serial;
    DWORD file_index_high;
    DWORD file_index_low;
    U64 size;
    U64 write_time;
} FileFingerprint;

static HANDLE private_session_lock=INVALID_HANDLE_VALUE;
static HANDLE recovery_output_mutex=INVALID_HANDLE_VALUE;
static HANDLE recovery_final_mutex=INVALID_HANDLE_VALUE;

static int normalize_path(const wchar_t *, wchar_t [PATH_CAP]);
static int path_is_file(const wchar_t *);
static int path_is_directory(const wchar_t *);
static int same_directory_object(const wchar_t *, const wchar_t *);
static int same_existing_file_object_paths(const wchar_t *, const wchar_t *);
static int has_extension(const wchar_t *, const wchar_t *);
static int file_has_mp4_signature(const wchar_t *);
static int same_path(const wchar_t *, const wchar_t *);
static int prompt_existing_file(const wchar_t *, const wchar_t *, wchar_t [PATH_CAP]);
static int prompt_existing_file_or_directory(const wchar_t *, wchar_t [PATH_CAP]);
static int prompt_directory(const wchar_t *, const wchar_t *, wchar_t [PATH_CAP]);
static int ask_yes_no(const wchar_t *, int);
static void trim_line(wchar_t *);
static int get_parent_directory(const wchar_t *, wchar_t [PATH_CAP]);
static int path_join(wchar_t *, size_t, const wchar_t *, const wchar_t *);
static int ensure_toolkit(const wchar_t *);
static int create_private_tool_session(wchar_t [PATH_CAP], wchar_t [PATH_CAP]);
static int cleanup_private_tree(const wchar_t *);
static void close_private_session_lock(void);
static void cleanup_abandoned_tool_sessions(const wchar_t *);
static U64 path_identity_hash(const wchar_t *);
static int acquire_recovery_mutex(const wchar_t *);
static int acquire_final_mutex(const wchar_t *);
static void release_recovery_mutex(void);
static int get_file_size(const wchar_t *, U64 *);
static int get_stem(const wchar_t *, wchar_t *, size_t);
static int ensure_output_space(const wchar_t *, wchar_t [PATH_CAP], U64, const wchar_t *);
static int build_output_paths(const wchar_t *, const wchar_t *, wchar_t [PATH_CAP],
                              wchar_t [PATH_CAP], wchar_t [PATH_CAP]);
static int remove_existing_output(const wchar_t *, const wchar_t *);
static void remove_completed_marker_best_effort(const wchar_t *);
static int run_untrunc(const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *,
                       int, const wchar_t *);
static int validate_custom_untrunc_arguments(const wchar_t *);
static int get_file_fingerprint(const wchar_t *, FileFingerprint *);
static int fingerprints_equal(const FileFingerprint *, const FileFingerprint *);
static int resume_completed_intermediate(const wchar_t *, const wchar_t *, const wchar_t *,
                                         const wchar_t *, const wchar_t *, const wchar_t *, int);
static int seal_completed_intermediate(const wchar_t *, const wchar_t *, const wchar_t *,
                                       const wchar_t *, const wchar_t *, const wchar_t *,
                                       const wchar_t *, int,
                                       const FileFingerprint *, const FileFingerprint *);
static int probe_reference(const wchar_t *, const wchar_t *, const wchar_t *, ProbeInfo *);
static int probe_video(const wchar_t *, const wchar_t *, const wchar_t *, ProbeInfo *, int);
static int probe_frame_structure(const wchar_t *, const wchar_t *, const wchar_t *, ProbeInfo *);
static int probe_audio_streams(const wchar_t *, const wchar_t *, const wchar_t *, AudioInfo *);
static void print_audio_streams(const AudioInfo *);
static int matching_audio_streams(const AudioInfo *, const AudioInfo *);
static int valid_rate(const char *);
static int append_suffix_path(const wchar_t *, const wchar_t *, wchar_t [PATH_CAP]);
static int run_stream_copy(const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *);
static int sha256_file(const wchar_t *, char [65]);
static void print_license_info(void);
static int open_bundled_license_zip(void);
static void interactive_license_page(void);
static int mux_encoded_video_with_audio(const wchar_t *, const wchar_t *, const wchar_t *,
                                        const wchar_t *, const wchar_t *);
static int validate_video_matches(const wchar_t *, const wchar_t *, const wchar_t *,
                                  const ProbeInfo *, int);
static int run_encode_fallback_chain(const wchar_t *, const wchar_t *, const wchar_t *,
                                     const wchar_t *, const wchar_t *, const wchar_t *,
                                     const wchar_t *, const wchar_t *, const wchar_t *,
                                     const wchar_t *, const ProbeInfo *, int, int);
static void remove_passlogs(const wchar_t *);
static void print_win_error(const wchar_t *, DWORD);
static int color_value_known(const char *);
static int ascii_to_wide(const char *, wchar_t *, size_t);
static int run_process(const wchar_t *, const wchar_t *const [], int,
                       const wchar_t *, int, DWORD *);
static int run_capture(const wchar_t *, const wchar_t *const [], int,
                       const wchar_t *, char *, size_t, DWORD *);

typedef enum { TOOLING_RSV, TOOLING_CLASSIC, TOOLING_CUSTOM } ToolingMode;
typedef enum { OUTPUT_COPY, OUTPUT_ENCODE } OutputMode;
typedef enum { FFMPEG_AUTO, FFMPEG_9, FFMPEG_8 } FFmpegMode;
typedef enum {
    ENCODER_AUTO,
    ENCODER_NVIDIA,
    ENCODER_AMD,
    ENCODER_INTEL,
    ENCODER_SOFTWARE
} EncoderMode;

typedef struct {
    ToolingMode tooling;
    OutputMode output_mode;
    EncoderMode encoder_mode;
    FFmpegMode ffmpeg_mode;
    int keep_intermediate;
    int verify_only;
    int show_help;
    int show_license;
    int open_license_zip;
    int direct_menu;
    int export_set;
    int batch_item;
    int replace_final_confirmed;
    wchar_t good[PATH_CAP];
    wchar_t broken[PATH_CAP];
    wchar_t export_dir[PATH_CAP];
    wchar_t batch_source_dir[PATH_CAP];
    wchar_t custom_untrunc_args[CUSTOM_UNTRUNC_CAP];
} RecoveryConfig;

typedef struct {
    int argc;
    wchar_t **argv;
    wchar_t *storage;
} WideArguments;

typedef struct {
    wchar_t **items;
    size_t count;
    size_t capacity;
    size_t skipped;
} PathList;

static int parse_wide_command_line(WideArguments *result) {
    const wchar_t *p = GetCommandLineW();
    size_t length = wcslen(p), pointer_cap = length/2 + 3;
    wchar_t *write;
    int argc = 0;
    result->argv = (wchar_t **)calloc(pointer_cap,sizeof(wchar_t *));
    result->storage = (wchar_t *)calloc(length+1,sizeof(wchar_t));
    if (!result->argv || !result->storage) {
        free(result->argv); free(result->storage);
        result->argv=NULL; result->storage=NULL;
        return 0;
    }
    write=result->storage;
    while (*p) {
        int quoted=0;
        while (*p==L' ' || *p==L'\t') ++p;
        if (!*p) break;
        if ((size_t)argc+1 >= pointer_cap) {
            free(result->argv); free(result->storage);
            result->argv=NULL; result->storage=NULL; result->argc=0;
            return 0;
        }
        result->argv[argc++]=write;
        while (*p) {
            size_t slashes=0, i;
            if (!quoted && (*p==L' ' || *p==L'\t')) break;
            while (*p==L'\\') { ++slashes; ++p; }
            if (*p==L'"') {
                for (i=0;i<slashes/2;++i) *write++=L'\\';
                if (slashes&1U) { *write++=L'"'; ++p; }
                else if (quoted && p[1]==L'"') { *write++=L'"'; p+=2; }
                else { quoted=!quoted; ++p; }
            } else {
                for (i=0;i<slashes;++i) *write++=L'\\';
                if (!*p || (!quoted && (*p==L' ' || *p==L'\t'))) break;
                *write++=*p++;
            }
        }
        *write++=0;
        while (*p==L' ' || *p==L'\t') ++p;
    }
    result->argv[argc]=NULL;
    result->argc=argc;
    return 1;
}

static void free_wide_arguments(WideArguments *args) {
    free(args->argv);
    free(args->storage);
    args->argv=NULL; args->storage=NULL; args->argc=0;
}

static void print_help(void) {
    wprintf(L"Usage:\n  RSVtoMP4 [options] <working-reference> [corrupt-file-or-folder]\n\n"
            L"Options:\n"
            L"  --auto, --mp4          MP4/RSV recovery mode (default)\n"
            L"  --rsv-tooling          Use untrunc -rsv-ben (default)\n"
            L"  --classic              Use classic untrunc arguments\n"
            L"  --untrunc-args <text>  Use exactly these custom untrunc flags. The wrapper\n"
            L"                         appends -dst, output, reference, and damaged paths.\n"
            L"  --copy                 1:1 stream-copy finalization (default)\n"
            L"  --encode               Sony codec-matched lossy salvage transcode\n"
            L"  --encoder <mode>       auto (default), nvenc, amd, intel, or software\n"
            L"  --nvenc/--amd/--intel/--software\n"
            L"                         Shorthand encoder preferences.\n"
            L"  --ffmpeg <version>     auto (default), 9, or 8\n"
            L"  --ffmpeg-auto/--ffmpeg-9/--ffmpeg-8\n"
            L"                         Auto tries FFmpeg 9 then 8 for hardware encoding.\n"
            L"  --keep-intermediate    Keep <name>-intermediate.MP4\n"
            L"  --discard-intermediate Discard it after verified success (default)\n"
            L"  -o, --output-dir <dir> Export to an existing directory\n"
            L"  --verify               Validate/extract the pinned toolkit only\n"
            L"  --license              Show bundled software license information (standalone)\n"
            L"  --license-zip          Open bundled license.zip in Explorer (standalone)\n"
            L"  -h, --help             Show this help\n"
            L"  --                     Treat all following arguments as filenames\n\n"
            L"With no arguments, a single interactive recovery menu is shown.\n"
            L"A folder is processed nonrecursively with one working MP4 reference file.\n"
            L"Corrupt recordings may use any extension. With only a reference, the\n"
            L"corrupt file or folder is requested.\n");
}

static void print_banner(void) {
    wprintf(L"RSVtoMP4 [Version %ls]\n"
            L"(c) Jesse Charlie. https://github.com/JesseNaser/RSVtoMP4\n\n",APP_VERSION);
}

static void print_license_info(void) {
    wprintf(L"RSVtoMP4 version %ls licensed under AGPLv3\n"
            L"       https://github.com/JesseNaser/RSVtoMP4\n\n"
            L"untrunc version a87f33a licensed under GPLv2\n"
            L"       https://github.com/anthwlock/untrunc\n\n"
            L"ffmpeg version 9.0 (full-shared) is licensed LGPLv3\n"
            L"       https://github.com/FFmpeg/FFmpeg\n"
            L"       https://www.gyan.dev/ffmpeg/builds\n\n"
            L"ffmpeg version 8.0 (essentials) is licensed GPLv3\n"
            L"       https://github.com/FFmpeg/FFmpeg\n"
            L"       https://www.gyan.dev/ffmpeg/builds\n",APP_VERSION);
}

static int set_normalized_path(const wchar_t *value, wchar_t out[PATH_CAP],
                               const wchar_t *description) {
    if (!value[0] || !normalize_path(value,out)) {
        fwprintf(stderr,L"ERROR: Invalid or overlong %ls path: %ls\n",description,value);
        return 0;
    }
    return 1;
}

static void select_tooling_mode(RecoveryConfig *config, ToolingMode mode) {
    config->tooling=mode;
    if (mode!=TOOLING_CUSTOM) config->custom_untrunc_args[0]=0;
}

static int parse_options(const WideArguments *args, RecoveryConfig *config) {
    int i, positional=0, end_options=0, verify_tokens=0;
    config->tooling=TOOLING_RSV;
    config->custom_untrunc_args[0]=0;
    config->output_mode=OUTPUT_COPY;
    config->encoder_mode=ENCODER_AUTO;
    config->ffmpeg_mode=FFMPEG_AUTO;
    config->keep_intermediate=0;
    config->direct_menu=args->argc==1;
    for (i=1;i<args->argc;++i) {
        const wchar_t *arg=args->argv[i];
        if (!end_options && !wcscmp(arg,L"--")) { end_options=1; continue; }
        if (!end_options && !_wcsicmp(arg,L"--license")) {
            if (args->argc!=2) {
                fwprintf(stderr,L"ERROR: The license command must be used by itself.\n");
                return 0;
            }
            config->show_license=1;
            continue;
        }
        if (!end_options && !_wcsicmp(arg,L"--license-zip")) {
            if (args->argc!=2) {
                fwprintf(stderr,L"ERROR: The license-zip command must be used by itself.\n");
                return 0;
            }
            config->open_license_zip=1;
            continue;
        }
        if (!end_options && arg[0]==L'-') {
            if (!_wcsicmp(arg,L"-h") || !_wcsicmp(arg,L"--help")) config->show_help=1;
            else if (!_wcsicmp(arg,L"--verify")) { config->verify_only=1; ++verify_tokens; }
            else if (!_wcsicmp(arg,L"--auto") || !_wcsicmp(arg,L"--mp4")) { /* compatibility */ }
            else if (!_wcsicmp(arg,L"--rsv-tooling"))
                select_tooling_mode(config,TOOLING_RSV);
            else if (!_wcsicmp(arg,L"--classic"))
                select_tooling_mode(config,TOOLING_CLASSIC);
            else if (!_wcsicmp(arg,L"--untrunc-args")) {
                const wchar_t *custom;
                if (++i>=args->argc) {
                    fwprintf(stderr,L"ERROR: --untrunc-args requires a quoted argument string.\n");
                    return 0;
                }
                custom=args->argv[i];
                if (!custom[0] || wcslen(custom)>=CUSTOM_UNTRUNC_CAP) {
                    fwprintf(stderr,L"ERROR: Custom untrunc arguments are empty or too long.\n");
                    return 0;
                }
                if (!validate_custom_untrunc_arguments(custom)) return 0;
                wcscpy(config->custom_untrunc_args,custom);
                config->tooling=TOOLING_CUSTOM;
            }
            else if (!_wcsicmp(arg,L"--copy")) config->output_mode=OUTPUT_COPY;
            else if (!_wcsicmp(arg,L"--encode")) config->output_mode=OUTPUT_ENCODE;
            else if (!_wcsicmp(arg,L"--nvenc")) config->encoder_mode=ENCODER_NVIDIA;
            else if (!_wcsicmp(arg,L"--amd")) config->encoder_mode=ENCODER_AMD;
            else if (!_wcsicmp(arg,L"--intel")) config->encoder_mode=ENCODER_INTEL;
            else if (!_wcsicmp(arg,L"--software")) config->encoder_mode=ENCODER_SOFTWARE;
            else if (!_wcsicmp(arg,L"--ffmpeg-auto")) config->ffmpeg_mode=FFMPEG_AUTO;
            else if (!_wcsicmp(arg,L"--ffmpeg-9")) config->ffmpeg_mode=FFMPEG_9;
            else if (!_wcsicmp(arg,L"--ffmpeg-8")) config->ffmpeg_mode=FFMPEG_8;
            else if (!_wcsicmp(arg,L"--ffmpeg")) {
                const wchar_t *version;
                if (++i>=args->argc) {
                    fwprintf(stderr,L"ERROR: --ffmpeg requires auto, 9, or 8.\n");
                    return 0;
                }
                version=args->argv[i];
                if (!_wcsicmp(version,L"auto")) config->ffmpeg_mode=FFMPEG_AUTO;
                else if (!_wcsicmp(version,L"9") || !_wcsicmp(version,L"ffmpeg9"))
                    config->ffmpeg_mode=FFMPEG_9;
                else if (!_wcsicmp(version,L"8") || !_wcsicmp(version,L"ffmpeg8"))
                    config->ffmpeg_mode=FFMPEG_8;
                else {
                    fwprintf(stderr,L"ERROR: Unknown FFmpeg version: %ls\n",version);
                    return 0;
                }
            }
            else if (!_wcsicmp(arg,L"--encoder")) {
                const wchar_t *mode;
                if (++i>=args->argc) {
                    fwprintf(stderr,L"ERROR: --encoder requires auto, nvenc, amd, intel, or software.\n");
                    return 0;
                }
                mode=args->argv[i];
                if (!_wcsicmp(mode,L"auto")) config->encoder_mode=ENCODER_AUTO;
                else if (!_wcsicmp(mode,L"nvenc") || !_wcsicmp(mode,L"nvidia"))
                    config->encoder_mode=ENCODER_NVIDIA;
                else if (!_wcsicmp(mode,L"amd") || !_wcsicmp(mode,L"amf"))
                    config->encoder_mode=ENCODER_AMD;
                else if (!_wcsicmp(mode,L"intel") || !_wcsicmp(mode,L"qsv"))
                    config->encoder_mode=ENCODER_INTEL;
                else if (!_wcsicmp(mode,L"software")) config->encoder_mode=ENCODER_SOFTWARE;
                else {
                    fwprintf(stderr,L"ERROR: Unknown encoder mode: %ls\n",mode);
                    return 0;
                }
            }
            else if (!_wcsicmp(arg,L"--keep-intermediate")) config->keep_intermediate=1;
            else if (!_wcsicmp(arg,L"--discard-intermediate")) config->keep_intermediate=0;
            else if (!_wcsicmp(arg,L"-o") || !_wcsicmp(arg,L"--output-dir")) {
                if (++i>=args->argc) {
                    fwprintf(stderr,L"ERROR: %ls requires a directory.\n",arg);
                    return 0;
                }
                if (!set_normalized_path(args->argv[i],config->export_dir,L"output directory")) return 0;
                config->export_set=1;
            } else {
                fwprintf(stderr,L"ERROR: Unknown option: %ls\nUse --help for usage.\n",arg);
                return 0;
            }
            continue;
        }
        if (positional==0) {
            if (!set_normalized_path(arg,config->good,L"working reference")) return 0;
        } else if (positional==1) {
            if (!set_normalized_path(arg,config->broken,L"corrupt file or folder")) return 0;
        } else {
            fwprintf(stderr,L"ERROR: Too many file arguments.\nUse --help for usage.\n");
            return 0;
        }
        ++positional;
    }
    if (config->show_license || config->open_license_zip) return 1;
    if (config->show_help) return 1;
    if (config->verify_only) {
        if (args->argc!=2 || verify_tokens!=1) {
            fwprintf(stderr,L"ERROR: --verify must be used by itself.\n");
            return 0;
        }
        return 1;
    }
    if (!config->direct_menu && positional==0) {
        fwprintf(stderr,L"ERROR: A working reference is required.\nUse --help for usage.\n");
        return 0;
    }
    return 1;
}


static int validate_recovery_inputs(const RecoveryConfig *config) {
    if (!config->good[0] || !path_is_file(config->good)) {
        fwprintf(stderr,L"ERROR: Working reference file not found: %ls\n",config->good);
        return 0;
    }
    if (!config->broken[0] ||
        (!path_is_file(config->broken) && !path_is_directory(config->broken))) {
        fwprintf(stderr,L"ERROR: Corrupt file or folder not found: %ls\n",config->broken);
        return 0;
    }
    if (!file_has_mp4_signature(config->good)) {
        fwprintf(stderr,L"ERROR: MP4/RSV recovery requires a working reference with a real MP4 signature:\n  %ls\n"
                         L"The filename extension alone is not accepted.\n",config->good);
        return 0;
    }
    if (same_path(config->good,config->broken) ||
        (path_is_file(config->broken) &&
         same_existing_file_object_paths(config->good,config->broken))) {
        fwprintf(stderr,L"ERROR: Reference and corrupt paths must differ.\n");
        return 0;
    }
    if (config->export_set && !path_is_directory(config->export_dir)) {
        fwprintf(stderr,L"ERROR: Output directory not found: %ls\n",config->export_dir);
        return 0;
    }
    if (path_is_directory(config->broken) && config->export_set &&
        (same_path(config->broken,config->export_dir) ||
         same_directory_object(config->broken,config->export_dir))) {
        fwprintf(stderr,L"ERROR: Batch output cannot be the scanned folder itself.\n"
                         L"Choose another --output-dir so recovered files cannot be rescanned.\n");
        return 0;
    }
    if (path_is_directory(config->broken) &&
        (GetFileAttributesW(config->broken)&FILE_ATTRIBUTE_REPARSE_POINT)) {
        fwprintf(stderr,L"ERROR: The batch input folder cannot be a junction or symbolic link.\n");
        return 0;
    }
    if (config->tooling==TOOLING_CUSTOM &&
        !validate_custom_untrunc_arguments(config->custom_untrunc_args)) return 0;
    return 1;
}

static const wchar_t *tooling_mode_name(const RecoveryConfig *config) {
    if (config->tooling==TOOLING_CLASSIC) return L"Classic Tooling";
    if (config->tooling==TOOLING_CUSTOM) return L"Custom untrunc flags";
    return L"RSV Tooling (-rsv-ben) [default]";
}

static const wchar_t *ffmpeg_mode_name(FFmpegMode mode) {
    if (mode==FFMPEG_9) return L"FFmpeg 9 only";
    if (mode==FFMPEG_8) return L"FFmpeg 8 only";
    return L"Auto: FFmpeg 9, then FFmpeg 8 for hardware [default]";
}

static int recovery_marker_mode(const RecoveryConfig *config) {
    uint32_t hash=2166136261U;
    const wchar_t *p;
    if (config->tooling!=TOOLING_CUSTOM) return (int)config->tooling;
    for (p=config->custom_untrunc_args;*p;++p) {
        uint32_t value=(uint32_t)*p;
        hash^=value&0xffU; hash*=16777619U;
        hash^=(value>>8)&0xffU; hash*=16777619U;
        hash^=(value>>16)&0xffU; hash*=16777619U;
        hash^=(value>>24)&0xffU; hash*=16777619U;
    }
    return (int)(0x40000000U|(hash&0x3fffffffU));
}

static const wchar_t *encoder_mode_name(EncoderMode mode) {
    switch (mode) {
        case ENCODER_NVIDIA: return L"NVIDIA preferred (fallback enabled)";
        case ENCODER_AMD: return L"AMD preferred (fallback enabled)";
        case ENCODER_INTEL: return L"Intel preferred (fallback enabled)";
        case ENCODER_SOFTWARE: return L"Software only";
        default: return L"Auto detect [default]";
    }
}

static void print_reference_requirement(void) {
    wprintf(L"\nIMPORTANT: The working MP4 must come directly from the Sony camera's recording media,\n"
            L"must use exactly the same recording settings as every corrupt recording, and must not\n"
            L"be re-encoded footage.\n");
}

static void interactive_license_page(void) {
    wchar_t choice[64];
    for (;;) {
        wprintf(L"\n============================================================\n"
                L" RSVtoMP4 Licenses\n"
                L"============================================================\n\n");
        print_license_info();
        wprintf(L"\n  O  Open license.zip\n"
                L"  B  Back\n"
                L"============================================================\n> ");
        fflush(stdout);
        if (!fgetws(choice,(int)ARRAY_COUNT(choice),stdin)) return;
        trim_line(choice);
        if (!_wcsicmp(choice,L"o")) {
            if (!open_bundled_license_zip())
                wprintf(L"Could not open the bundled license archive.\n");
        } else if (!_wcsicmp(choice,L"b")) return;
        else wprintf(L"Choose O or B.\n");
    }
}

static int interactive_menu(RecoveryConfig *config) {
    wchar_t choice[64], custom[CUSTOM_UNTRUNC_CAP], default_dir[PATH_CAP];
    for (;;) {
        const wchar_t *export_display=path_is_directory(config->broken)?
            L"RSVtoMP4-Recovered child folder":L"Same folder as corrupt file";
        const wchar_t *custom_display=
            config->tooling==TOOLING_CUSTOM && config->custom_untrunc_args[0]?
                config->custom_untrunc_args:L"<not active>";
        if (config->export_set) export_display=config->export_dir;
        wprintf(L"\n============================================================\n"
                L" RSVtoMP4 Recovery Menu\n"
                L"============================================================\n"
                L"  1  Working MP4 reference : %ls\n"
                L"  2  Corrupt file/folder   : %ls\n"
                L"  3  Recovery tooling      : %ls\n"
                L"  4  Custom untrunc flags  : %ls\n"
                L"  5  Final output          : %ls\n"
                L"  6  Encoder backend       : %ls\n"
                L"  7  FFmpeg version        : %ls\n"
                L"  8  Intermediate          : %ls\n"
                L"  9  Export directory      : %ls\n"
                L"\n  R  Recover\n  Q  Quit\n  L  License\n"
                L"============================================================\n> ",
                config->good[0]?config->good:L"<not selected>",
                config->broken[0]?config->broken:L"<not selected>",
                tooling_mode_name(config),custom_display,
                config->output_mode==OUTPUT_COPY?L"1:1 (stream copy) [default]":
                                                       L"Codec-Matched Lossy (encode)",
                encoder_mode_name(config->encoder_mode),
                ffmpeg_mode_name(config->ffmpeg_mode),
                config->keep_intermediate?L"Keep":L"Discard after success [default]",
                export_display);
        fflush(stdout);
        if (!fgetws(choice,(int)ARRAY_COUNT(choice),stdin)) return 0;
        trim_line(choice);
        if (!_wcsicmp(choice,L"1")) {
            prompt_existing_file(L"Working MP4 copied directly from the Sony SD card:\n> ",
                                 NULL,config->good);
        } else if (!_wcsicmp(choice,L"2")) {
            prompt_existing_file_or_directory(
                L"Corrupt Sony recording file (any extension) or folder:\n> ",config->broken);
        } else if (!_wcsicmp(choice,L"3")) {
            /* Custom mode is entered only through option 4. Selecting a preset
               intentionally forgets custom flags so stale options cannot appear
               active or be reused accidentally. */
            select_tooling_mode(config,
                config->tooling==TOOLING_RSV?TOOLING_CLASSIC:TOOLING_RSV);
        } else if (!_wcsicmp(choice,L"4")) {
            wprintf(L"Enter custom untrunc flags only. The program will append\n"
                    L"-dst <intermediate> <reference> <damaged>. Empty input cancels.\n> ");
            fflush(stdout);
            if (!fgetws(custom,(int)ARRAY_COUNT(custom),stdin)) return 0;
            trim_line(custom);
            if (custom[0] && validate_custom_untrunc_arguments(custom)) {
                wcscpy(config->custom_untrunc_args,custom);
                config->tooling=TOOLING_CUSTOM;
            }
        } else if (!_wcsicmp(choice,L"5")) {
            config->output_mode=config->output_mode==OUTPUT_COPY?OUTPUT_ENCODE:OUTPUT_COPY;
        } else if (!_wcsicmp(choice,L"6")) {
            config->encoder_mode=(EncoderMode)(((int)config->encoder_mode+1)%5);
        } else if (!_wcsicmp(choice,L"7")) {
            config->ffmpeg_mode=(FFmpegMode)(((int)config->ffmpeg_mode+1)%3);
        } else if (!_wcsicmp(choice,L"8")) {
            config->keep_intermediate=!config->keep_intermediate;
        } else if (!_wcsicmp(choice,L"9")) {
            if (config->broken[0] && path_is_directory(config->broken))
                wcscpy(default_dir,config->broken);
            else if (config->broken[0] && get_parent_directory(config->broken,default_dir)) {}
            else {
                DWORD length=GetCurrentDirectoryW(PATH_CAP,default_dir);
                if (!length || length>=PATH_CAP) wcscpy(default_dir,L".");
            }
            if (prompt_directory(L"Export directory",default_dir,config->export_dir))
                config->export_set=1;
        } else if (!_wcsicmp(choice,L"r")) {
            if (!config->good[0] || !config->broken[0]) {
                wprintf(L"Select both the working reference and corrupt file or folder first.\n");
                continue;
            }
            if (!validate_recovery_inputs(config)) continue;
            print_reference_requirement();
            if (!ask_yes_no(L"Confirm that the working MP4 meets all three requirements.",0)) continue;
            return 1;
        } else if (!_wcsicmp(choice,L"q")) return 0;
        else if (!_wcsicmp(choice,L"l")) interactive_license_page();
        else wprintf(L"Choose 1-9, R, Q, or L.\n");
    }
}

static int confirm_replace_output(const wchar_t *path, const wchar_t *description) {
    DWORD attrs=GetFileAttributesW(path);
    if (attrs==INVALID_FILE_ATTRIBUTES) return 1;
    if (attrs&FILE_ATTRIBUTE_DIRECTORY) {
        fwprintf(stderr,L"ERROR: %ls path is a directory: %ls\n",description,path);
        return 0;
    }
    wprintf(L"%ls already exists:\n  %ls\n",description,path);
    return ask_yes_no(L"Replace it only after the new file passes validation?",0);
}

static int remove_marker_artifact(const wchar_t *path, const wchar_t *description) {
    if (DeleteFileW(path) || GetLastError()==ERROR_FILE_NOT_FOUND) return 1;
    print_win_error(description,GetLastError());
    return 0;
}

static void remove_completed_marker_best_effort(const wchar_t *marker) {
    unsigned attempt;
    DWORD error=NO_ERROR;
    for (attempt=0;attempt<5;++attempt) {
        if (DeleteFileW(marker) || GetLastError()==ERROR_FILE_NOT_FOUND) return;
        error=GetLastError();
        Sleep(50);
    }
    print_win_error(L"Could not discard the now-unused completion marker",error);
    wprintf(L"WARNING: Recovery succeeded, but a hidden completion marker remains.\n");
}

static int remove_orphan_marker_if_safe(const wchar_t *marker,
                                        const wchar_t *intermediate,
                                        int *resume_status) {
    DWORD error;
    if (*resume_status>=0 || GetFileAttributesW(intermediate)!=INVALID_FILE_ATTRIBUTES)
        return 1;
    error=GetLastError();
    if (error!=ERROR_FILE_NOT_FOUND && error!=ERROR_PATH_NOT_FOUND) return 1;
    if (!remove_marker_artifact(marker,L"Could not remove an orphaned completion marker"))
        return 0;
    *resume_status=0;
    return 1;
}

static void hash_identity_dword(U64 *hash, DWORD value) {
    unsigned shift;
    for (shift=0;shift<32;shift+=8) {
        *hash^=(unsigned char)(value>>shift);
        *hash*=1099511628211ULL;
    }
}

static void hash_identity_text(U64 *hash, const wchar_t *text_value) {
    while (*text_value) {
        unsigned value=(unsigned)towlower(*text_value++);
        if (value==(unsigned)L'/') value=(unsigned)L'\\';
        *hash^=(unsigned char)value; *hash*=1099511628211ULL;
        *hash^=(unsigned char)(value>>8); *hash*=1099511628211ULL;
    }
}

static U64 path_identity_hash(const wchar_t *path) {
    U64 hash=1469598103934665603ULL;
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE handle;
    {
        wchar_t parent[PATH_CAP];
        const wchar_t *name=wcsrchr(path,L'\\');
        if (!name) name=wcsrchr(path,L'/');
        if (name && get_parent_directory(path,parent)) {
            handle=CreateFileW(parent,FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                               NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
            if (handle!=INVALID_HANDLE_VALUE) {
                if (GetFileInformationByHandle(handle,&info) &&
                    (info.nFileIndexHigh || info.nFileIndexLow)) {
                    hash^=1; hash*=1099511628211ULL;
                    hash_identity_dword(&hash,info.dwVolumeSerialNumber);
                    hash_identity_dword(&hash,info.nFileIndexHigh);
                    hash_identity_dword(&hash,info.nFileIndexLow);
                    hash_identity_text(&hash,name+1);
                    CloseHandle(handle);
                    return hash;
                }
                CloseHandle(handle);
            }
        }
    }
    hash_identity_text(&hash,path);
    return hash;
}

static void release_one_mutex(HANDLE *mutex) {
    if (*mutex!=INVALID_HANDLE_VALUE) {
        ReleaseMutex(*mutex);
        CloseHandle(*mutex);
        *mutex=INVALID_HANDLE_VALUE;
    }
}

static void release_recovery_mutex(void) {
    release_one_mutex(&recovery_final_mutex);
    release_one_mutex(&recovery_output_mutex);
}

static int acquire_path_mutex(const wchar_t *path, HANDLE *mutex,
                              const wchar_t *description) {
    wchar_t name[96];
    U64 hash=path_identity_hash(path);
    DWORD wait_result;
    int written;
    release_one_mutex(mutex);
    written=_snwprintf(name,ARRAY_COUNT(name),L"Local\\RSVtoMP4-Recovery-%08lx%08lx",
                       (unsigned long)(hash>>32),(unsigned long)hash);
    if (written<0 || (size_t)written>=ARRAY_COUNT(name)) return 0;
    *mutex=CreateMutexW(NULL,FALSE,name);
    if (*mutex==NULL) {
        *mutex=INVALID_HANDLE_VALUE;
        print_win_error(L"Could not create the recovery output lock",GetLastError());
        return 0;
    }
    wait_result=WaitForSingleObject(*mutex,0);
    if (wait_result==WAIT_OBJECT_0 || wait_result==WAIT_ABANDONED) return 1;
    CloseHandle(*mutex);
    *mutex=INVALID_HANDLE_VALUE;
    if (wait_result==WAIT_TIMEOUT)
        fwprintf(stderr,L"ERROR: Another RSVtoMP4 process is already using this %ls path:\n  %ls\n",
                 description,path);
    else print_win_error(L"Could not acquire the recovery output lock",GetLastError());
    return 0;
}

static int acquire_recovery_mutex(const wchar_t *intermediate) {
    release_recovery_mutex();
    return acquire_path_mutex(intermediate,&recovery_output_mutex,L"intermediate");
}

static int acquire_final_mutex(const wchar_t *final) {
    return acquire_path_mutex(final,&recovery_final_mutex,L"final output");
}

static int wide_ends_with_ci(const wchar_t *value, const wchar_t *suffix) {
    size_t value_length=wcslen(value), suffix_length=wcslen(suffix);
    return value_length>=suffix_length &&
           !_wcsicmp(value+value_length-suffix_length,suffix);
}

static int is_recovery_artifact_name(const wchar_t *name) {
    return wide_ends_with_ci(name,L"-intermediate.MP4") ||
           wide_ends_with_ci(name,L".rsvtomp4-complete") ||
           wide_ends_with_ci(name,L".rsvtomp4-complete.writing") ||
           wide_ends_with_ci(name,L"-encoding.tmp.MP4") ||
           wide_ends_with_ci(name,L".encoder-test.MP4") ||
           wide_ends_with_ci(name,L".passlog-0.log") ||
           wide_ends_with_ci(name,L".passlog-0.log.temp") ||
           wide_ends_with_ci(name,L".passlog-0.log.mbtree") ||
           wide_ends_with_ci(name,L".passlog-0.log.mbtree.temp") ||
           wide_ends_with_ci(name,L".passlog-0.log.cutree") ||
           wide_ends_with_ci(name,L".passlog-0.log.cutree.temp");
}

static int same_file_object_fingerprint(const FileFingerprint *a,
                                        const FileFingerprint *b) {
    return a->volume_serial==b->volume_serial &&
           a->file_index_high==b->file_index_high &&
           a->file_index_low==b->file_index_low;
}

static int same_existing_file_object_paths(const wchar_t *left, const wchar_t *right) {
    FileFingerprint a, b;
    return get_file_fingerprint(left,&a) && get_file_fingerprint(right,&b) &&
           same_file_object_fingerprint(&a,&b);
}

static int output_collides_with_input(const wchar_t *output, const wchar_t *input) {
    return same_path(output,input) || same_existing_file_object_paths(output,input);
}

static void free_path_list(PathList *list) {
    size_t i;
    for (i=0;i<list->count;++i) free(list->items[i]);
    free(list->items);
    memset(list,0,sizeof(*list));
}

static int append_path_list(PathList *list, const wchar_t *path) {
    wchar_t **grown;
    wchar_t *copy;
    size_t length=wcslen(path);
    if (list->count==list->capacity) {
        size_t new_capacity=list->capacity?list->capacity*2:32;
        if (new_capacity<list->capacity ||
            new_capacity>((size_t)-1)/sizeof(*list->items)) return 0;
        grown=(wchar_t **)realloc(list->items,new_capacity*sizeof(*list->items));
        if (!grown) return 0;
        list->items=grown;
        list->capacity=new_capacity;
    }
    if (length>((size_t)-1)/sizeof(wchar_t)-1) return 0;
    copy=(wchar_t *)malloc((length+1)*sizeof(wchar_t));
    if (!copy) return 0;
    memcpy(copy,path,(length+1)*sizeof(wchar_t));
    list->items[list->count++]=copy;
    return 1;
}

static int compare_wide_path_pointers(const void *left, const void *right) {
    const wchar_t *const *a=(const wchar_t *const *)left;
    const wchar_t *const *b=(const wchar_t *const *)right;
    return _wcsicmp(*a,*b);
}

static int enumerate_batch_inputs(const wchar_t *folder, const wchar_t *good,
                                  PathList *list) {
    wchar_t search[PATH_CAP], full[PATH_CAP], executable[PATH_CAP];
    WIN32_FIND_DATAW found;
    HANDLE finder;
    DWORD module_length=GetModuleFileNameW(NULL,executable,PATH_CAP);
    FileFingerprint good_identity, executable_identity;
    int have_good_identity, have_executable_identity;
    memset(list,0,sizeof(*list));
    if (!module_length || module_length>=PATH_CAP ||
        !path_join(search,PATH_CAP,folder,L"*")) {
        fwprintf(stderr,L"ERROR: Batch scan path is too long.\n");
        return 0;
    }
    have_good_identity=get_file_fingerprint(good,&good_identity);
    have_executable_identity=get_file_fingerprint(executable,&executable_identity);
    finder=FindFirstFileW(search,&found);
    if (finder==INVALID_HANDLE_VALUE) {
        print_win_error(L"Could not enumerate the corrupt-recording folder",GetLastError());
        return 0;
    }
    do {
        FileFingerprint candidate_identity;
        int have_candidate_identity;
        if (!wcscmp(found.cFileName,L".") || !wcscmp(found.cFileName,L"..") ||
            (found.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (found.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) {
            ++list->skipped;
            continue;
        }
        if (!path_join(full,PATH_CAP,folder,found.cFileName)) {
            fwprintf(stderr,L"ERROR: Batch input path is too long: %ls\n",found.cFileName);
            FindClose(finder); free_path_list(list); return 0;
        }
        have_candidate_identity=get_file_fingerprint(full,&candidate_identity);
        if (same_path(full,good) ||
            (have_candidate_identity && have_good_identity &&
             same_file_object_fingerprint(&candidate_identity,&good_identity)) ||
            same_path(full,executable) ||
            (have_candidate_identity && have_executable_identity &&
             same_file_object_fingerprint(&candidate_identity,&executable_identity)) ||
            is_recovery_artifact_name(found.cFileName)) {
            ++list->skipped;
            continue;
        }
        if (!append_path_list(list,full)) {
            fwprintf(stderr,L"ERROR: Not enough memory to snapshot the batch.\n");
            FindClose(finder); free_path_list(list); return 0;
        }
    } while (FindNextFileW(finder,&found));
    if (GetLastError()!=ERROR_NO_MORE_FILES) {
        DWORD error=GetLastError();
        FindClose(finder); free_path_list(list);
        print_win_error(L"Batch folder enumeration failed",error);
        return 0;
    }
    FindClose(finder);
    qsort(list->items,list->count,sizeof(*list->items),compare_wide_path_pointers);
    return 1;
}

static int validate_unique_batch_stems(const PathList *list) {
    wchar_t **stems;
    size_t i;
    int ok=0;
    stems=(wchar_t **)calloc(list->count,sizeof(*stems));
    if (!stems) return 0;
    for (i=0;i<list->count;++i) {
        wchar_t stem[PATH_CAP];
        size_t length;
        if (!get_stem(list->items[i],stem,ARRAY_COUNT(stem))) goto done;
        length=wcslen(stem);
        stems[i]=(wchar_t *)malloc((length+1)*sizeof(wchar_t));
        if (!stems[i]) goto done;
        memcpy(stems[i],stem,(length+1)*sizeof(wchar_t));
    }
    qsort(stems,list->count,sizeof(*stems),compare_wide_path_pointers);
    for (i=1;i<list->count;++i) {
        if (!_wcsicmp(stems[i-1],stems[i])) {
            fwprintf(stderr,L"ERROR: Multiple batch inputs have the output stem '%ls'.\n"
                             L"Rename one of them or process it into a different directory.\n",stems[i]);
            goto done;
        }
    }
    ok=1;
done:
    for (i=0;i<list->count;++i) free(stems[i]);
    free(stems);
    return ok;
}

static int ensure_batch_output_directory(const RecoveryConfig *config,
                                         wchar_t output[PATH_CAP]) {
    DWORD attrs;
    if (config->export_set) wcscpy(output,config->export_dir);
    else if (!path_join(output,PATH_CAP,config->broken,L"RSVtoMP4-Recovered")) {
        fwprintf(stderr,L"ERROR: Default batch output path is too long. Use --output-dir.\n");
        return 0;
    }
    if (same_path(output,config->broken) ||
        (path_is_directory(output) && same_directory_object(output,config->broken))) {
        fwprintf(stderr,L"ERROR: Batch output cannot be the scanned input folder.\n");
        return 0;
    }
    attrs=GetFileAttributesW(output);
    if (attrs==INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryW(output,NULL)) {
            print_win_error(L"Could not create the batch output directory",GetLastError());
            return 0;
        }
        wprintf(L"Created batch output directory:\n  %ls\n",output);
    } else if (!(attrs&FILE_ATTRIBUTE_DIRECTORY)) {
        fwprintf(stderr,L"ERROR: Batch output path is not a directory: %ls\n",output);
        return 0;
    }
    return 1;
}

static int validate_batch_artifact_paths(const RecoveryConfig *config,
                                         const PathList *inputs,
                                         const wchar_t *output_dir,
                                         const wchar_t *good) {
    PathList artifacts;
    wchar_t *memory=(wchar_t *)calloc(PATH_CAP*4,sizeof(wchar_t));
    wchar_t *stem, *intermediate, *final, *temporary;
    size_t i;
    int ok=0;
    memset(&artifacts,0,sizeof(artifacts));
    if (!memory) {
        fwprintf(stderr,L"ERROR: Not enough memory to validate batch output paths.\n");
        return 0;
    }
    stem=memory; intermediate=memory+PATH_CAP; final=memory+PATH_CAP*2;
    temporary=memory+PATH_CAP*3;
    for (i=0;i<inputs->count;++i) {
        wchar_t derived[PATH_CAP];
        if (!get_stem(inputs->items[i],stem,PATH_CAP) ||
            !build_output_paths(output_dir,stem,intermediate,final,temporary) ||
            !append_path_list(&artifacts,final) ||
            !append_path_list(&artifacts,intermediate) ||
            !append_path_list(&artifacts,temporary) ||
            !append_suffix_path(intermediate,L".rsvtomp4-complete",derived) ||
            !append_path_list(&artifacts,derived)) goto path_error;
        if (!append_suffix_path(derived,L".writing",stem) ||
            !append_path_list(&artifacts,stem)) goto path_error;
        if (config->output_mode==OUTPUT_ENCODE &&
            (!append_suffix_path(temporary,L".encoder-test.MP4",derived) ||
             !append_path_list(&artifacts,derived) ||
             !append_suffix_path(temporary,L".passlog",derived) ||
             !append_suffix_path(derived,L"-0.log",stem) ||
             !append_path_list(&artifacts,stem) ||
             !append_suffix_path(derived,L"-0.log.temp",stem) ||
             !append_path_list(&artifacts,stem) ||
             !append_suffix_path(derived,L"-0.log.mbtree",stem) ||
             !append_path_list(&artifacts,stem) ||
             !append_suffix_path(derived,L"-0.log.mbtree.temp",stem) ||
             !append_path_list(&artifacts,stem) ||
             !append_suffix_path(derived,L"-0.log.cutree",stem) ||
             !append_path_list(&artifacts,stem) ||
             !append_suffix_path(derived,L"-0.log.cutree.temp",stem) ||
             !append_path_list(&artifacts,stem))) goto path_error;
    }
    if (artifacts.count>1)
        qsort(artifacts.items,artifacts.count,sizeof(*artifacts.items),compare_wide_path_pointers);
    for (i=0;i<artifacts.count;++i) {
        if (output_collides_with_input(artifacts.items[i],good)) {
            fwprintf(stderr,L"ERROR: A batch artifact would overwrite the working reference:\n  %ls\n",
                     artifacts.items[i]);
            goto done;
        }
        if (i && !_wcsicmp(artifacts.items[i-1],artifacts.items[i])) {
            fwprintf(stderr,L"ERROR: Two batch jobs would use the same output artifact:\n  %ls\n"
                             L"Rename one input or choose a separate batch.\n",artifacts.items[i]);
            goto done;
        }
    }
    ok=1;
    goto done;
path_error:
    fwprintf(stderr,L"ERROR: A derived batch output path is too long or could not be recorded.\n");
done:
    free_path_list(&artifacts);
    free(memory);
    return ok;
}

static int application_inner(RecoveryConfig *config, wchar_t *path_memory,
                             const wchar_t *recovery_dir,
                             const wchar_t *legacy_ffmpeg,
                             const wchar_t *legacy_tool_dir) {
    wchar_t *tool_dir=path_memory+PATH_CAP*0, *marker=path_memory+PATH_CAP*1;
    wchar_t *ffmpeg=path_memory+PATH_CAP*2, *ffprobe=path_memory+PATH_CAP*3;
    wchar_t *broken=path_memory+PATH_CAP*4, *good=path_memory+PATH_CAP*5;
    wchar_t *export_dir=path_memory+PATH_CAP*6, *final_dir=path_memory+PATH_CAP*7;
    wchar_t *stem=path_memory+PATH_CAP*8, *intermediate=path_memory+PATH_CAP*9;
    wchar_t *final=path_memory+PATH_CAP*10, *temporary=path_memory+PATH_CAP*11;
    wchar_t *throwaway=path_memory+PATH_CAP*12, *new_final=path_memory+PATH_CAP*13;
    wchar_t *new_temp=path_memory+PATH_CAP*14, *test_output=path_memory+PATH_CAP*15;
    wchar_t *passlog=path_memory+PATH_CAP*16;
    wchar_t *marker_temp=path_memory+PATH_CAP*18;
    wchar_t *output_stem=path_memory+PATH_CAP*19;
    U64 broken_size, final_space_required;
    ProbeInfo probe, final_probe;
    AudioInfo intermediate_audio, final_audio;
    FileFingerprint good_before, broken_before;
    const char *fps;
    int ok, intermediate_kept=1;
    int resume_status, completed_intermediate=0, marker_mode;
    int intermediate_audio_available=0;
    const wchar_t *selected_ffmpeg, *selected_tool_dir;
    if (!path_join(ffmpeg,PATH_CAP,tool_dir,L"ffmpeg.exe") ||
        !path_join(ffprobe,PATH_CAP,tool_dir,L"ffprobe.exe")) return 1;
    selected_ffmpeg=config->ffmpeg_mode==FFMPEG_8?legacy_ffmpeg:ffmpeg;
    selected_tool_dir=config->ffmpeg_mode==FFMPEG_8?legacy_tool_dir:tool_dir;
    wcscpy(good,config->good);
    wcscpy(broken,config->broken);
    marker_mode=recovery_marker_mode(config);
    if (!get_file_size(broken,&broken_size) || !broken_size) {
        fwprintf(stderr,L"ERROR: The corrupt recording is empty or unreadable.\n");
        return 1;
    }
    if (config->export_set) wcscpy(export_dir,config->export_dir);
    else if (!get_parent_directory(broken,export_dir)) return 1;
    if (!get_stem(broken,stem,PATH_CAP)) return 1;
    wcscpy(output_stem,stem);
    wprintf(L"Container mode: MP4/RSV\nRecovery tooling: %ls\nFinal output: %ls\nEncoder backend: %ls%ls\nFFmpeg version: %ls\nIntermediate: %ls\n",
            tooling_mode_name(config),
            config->output_mode==OUTPUT_COPY?L"1:1 stream copy":L"Codec-Matched Lossy encoding",
            encoder_mode_name(config->encoder_mode),
            config->output_mode==OUTPUT_COPY?L" (not used by 1:1 mode)":L"",
            ffmpeg_mode_name(config->ffmpeg_mode),
            config->keep_intermediate?L"keep":L"discard after verified success");
    if (config->tooling==TOOLING_CUSTOM)
        wprintf(L"Custom untrunc flags: %ls\n",config->custom_untrunc_args);
    wprintf(L"\n");
    {
        unsigned collision_attempt;
        for (collision_attempt=0;collision_attempt<4;++collision_attempt) {
            if (!build_output_paths(export_dir,output_stem,intermediate,final,temporary)) {
                fwprintf(stderr,L"ERROR: Output path is too long.\n"); return 1;
            }
            if (!append_suffix_path(intermediate,L".rsvtomp4-complete",marker) ||
                !append_suffix_path(marker,L".writing",marker_temp)) {
                fwprintf(stderr,L"ERROR: Completion-marker path is too long.\n"); return 1;
            }
            if (!output_collides_with_input(final,good) &&
                !output_collides_with_input(final,broken) &&
                !output_collides_with_input(intermediate,good) &&
                !output_collides_with_input(intermediate,broken) &&
                !output_collides_with_input(temporary,good) &&
                !output_collides_with_input(temporary,broken) &&
                !output_collides_with_input(marker,good) &&
                !output_collides_with_input(marker,broken) &&
                !output_collides_with_input(marker_temp,good) &&
                !output_collides_with_input(marker_temp,broken)) break;
            if (wcslen(output_stem)+wcslen(L"-recovered")+1>PATH_CAP) return 1;
            wcscat(output_stem,L"-recovered");
        }
        if (collision_attempt==4) {
            fwprintf(stderr,L"ERROR: Could not choose a non-colliding output name.\n");
            return 1;
        }
        if (_wcsicmp(output_stem,stem))
            wprintf(L"Input/output name collision avoided; using output stem: %ls\n",output_stem);
    }
    if (output_collides_with_input(final,good) ||
        output_collides_with_input(intermediate,good) ||
        output_collides_with_input(marker,good) ||
        output_collides_with_input(marker_temp,good) ||
        output_collides_with_input(final,broken) ||
        output_collides_with_input(intermediate,broken) ||
        output_collides_with_input(marker,broken) ||
        output_collides_with_input(marker_temp,broken)) {
        fwprintf(stderr,L"ERROR: An output path would overwrite an input file. Choose another export directory.\n");
        return 1;
    }
    if (!acquire_recovery_mutex(intermediate)) return 1;
    if (!remove_marker_artifact(marker_temp,L"Could not remove the incomplete marker")) return 1;
    resume_status=resume_completed_intermediate(ffprobe,tool_dir,marker,good,broken,
                                                intermediate,marker_mode);
    if (!remove_orphan_marker_if_safe(marker,intermediate,&resume_status)) return 1;
    if (resume_status==1) completed_intermediate=1;
    else if (resume_status<0)
        wprintf(L"A stale or incomplete recovery marker was found; the intermediate will not be reused.\n");
    if (!completed_intermediate) {
        wcscpy(final_dir,export_dir);
        if (!ensure_output_space(L"the untrunc MP4 intermediate",export_dir,broken_size,
                                 config->batch_item?config->batch_source_dir:NULL)) return 1;
        if (config->batch_item) {
            if (_wcsicmp(config->export_dir,export_dir)) config->replace_final_confirmed=0;
            wcscpy(config->export_dir,export_dir);
        }
        if (_wcsicmp(final_dir,export_dir)) {
            if (!build_output_paths(export_dir,output_stem,intermediate,final,temporary) ||
                !append_suffix_path(intermediate,L".rsvtomp4-complete",marker) ||
                !append_suffix_path(marker,L".writing",marker_temp)) {
                fwprintf(stderr,L"ERROR: Output path is too long.\n"); return 1;
            }
            if (output_collides_with_input(final,good) ||
                output_collides_with_input(intermediate,good) ||
                output_collides_with_input(marker,good) ||
                output_collides_with_input(marker_temp,good) ||
                output_collides_with_input(final,broken) ||
                output_collides_with_input(intermediate,broken) ||
                output_collides_with_input(marker,broken) ||
                output_collides_with_input(marker_temp,broken)) {
                fwprintf(stderr,L"ERROR: An output path would overwrite an input file.\n");
                return 1;
            }
            if (!acquire_recovery_mutex(intermediate)) return 1;
            if (!remove_marker_artifact(marker_temp,L"Could not remove the incomplete marker")) return 1;
            resume_status=resume_completed_intermediate(ffprobe,tool_dir,marker,good,broken,
                                                        intermediate,marker_mode);
            if (!remove_orphan_marker_if_safe(marker,intermediate,&resume_status)) return 1;
            if (resume_status==1) completed_intermediate=1;
            else if (resume_status<0)
                wprintf(L"The new export directory contains a stale recovery marker; it will not be reused.\n");
        }
        if (!completed_intermediate) {
            if (!remove_existing_output(intermediate,L"Intermediate output")) return 1;
            if (!remove_marker_artifact(marker,L"Could not remove the stale completion marker")) return 1;
            if (!get_file_fingerprint(good,&good_before) ||
                !get_file_fingerprint(broken,&broken_before)) {
                fwprintf(stderr,L"ERROR: Could not record stable identities for both input files.\n");
                return 1;
            }
            if (!run_untrunc(recovery_dir,good,broken,intermediate,
                             (int)config->tooling,config->custom_untrunc_args)) return 1;
            if (!seal_completed_intermediate(ffprobe,tool_dir,marker,marker_temp,good,broken,
                                             intermediate,marker_mode,
                                             &good_before,&broken_before)) {
                fwprintf(stderr,L"ERROR: The recovered intermediate could not be marked complete.\n"
                                 L"It will not be reused automatically on the next run.\n");
                return 1;
            }
            wprintf(L"Recovery completion marker committed. A restart can safely resume here.\n");
        }
    }
    if (completed_intermediate) {
        wprintf(L"Found a fully written, validated intermediate from an earlier run.\n"
                L"Resuming at finalization without running untrunc again:\n  %ls\n",intermediate);
    }

    wprintf(L"\nReading the reference codec, rate, frame rate, and pixel format with ffprobe...\n");
    if (!probe_reference(ffprobe,tool_dir,good,&probe)) return 1;
    {
        int audio_probe=probe_audio_streams(ffprobe,tool_dir,intermediate,&intermediate_audio);
        if (audio_probe<0) {
            fwprintf(stderr,L"WARNING: ffprobe could not fully inspect the recovered audio.\n"
                             L"Finalization will still map every audio stream that FFmpeg can read,\n"
                             L"but exact audio-stream validation will be unavailable.\n");
        } else {
            intermediate_audio_available=1;
            print_audio_streams(&intermediate_audio);
        }
    }
    fps=valid_rate(probe.avg_frame_rate)?probe.avg_frame_rate:
        (valid_rate(probe.r_frame_rate)?probe.r_frame_rate:"unknown");
    wprintf(L"Reference video: codec=%hs, profile=%hs, level=%d, tag=%hs, %dx%d, pixel format=%hs, frame rate=%hs\n",
            probe.codec,probe.profile[0]?probe.profile:"unknown",probe.level,
            probe.codec_tag[0]?probe.codec_tag:"unknown",probe.width,probe.height,
            probe.pixel_format[0]?probe.pixel_format:"unknown",fps);
    if (probe.video_bitrate)
        wprintf(L"Reference video bitrate%ls: %I64u bits/s (about %I64u Mbit/s)\n",
                probe.format_bitrate?L" estimate":L"",probe.video_bitrate,
                (probe.video_bitrate+500000ULL)/1000000ULL);
    else wprintf(L"WARNING: ffprobe could not determine the reference video bitrate.\n");
    if (config->output_mode==OUTPUT_ENCODE) {
        if (!probe.video_bitrate || !valid_rate(fps)) {
            fwprintf(stderr,L"ERROR: Sony codec-matched salvage encoding needs a reference bitrate and frame rate.\n"
                             L"The intermediate has been kept. Retry with --copy.\n");
            return 1;
        }
        if (strcmp(probe.codec,"h264") && strcmp(probe.codec,"hevc")) {
            fwprintf(stderr,L"ERROR: Codec '%hs' is not a Sony camera MP4 AVC/HEVC format.\n"
                             L"The intermediate has been kept. Retry with --copy.\n",probe.codec);
            return 1;
        }
        if (probe.unsafe_hdr_metadata ||
            !strcmp(probe.codec_tag,"dvhe") || !strcmp(probe.codec_tag,"dvh1")) {
            fwprintf(stderr,L"ERROR: The reference contains HDR mastering/dynamic side data or Dolby Vision.\n"
                             L"That metadata cannot be recreated safely by this salvage transcode.\n"
                             L"The intermediate has been kept; retry with --copy to preserve it.\n");
            return 1;
        }
        if (!strcmp(probe.color_transfer,"smpte2084") ||
            !strcmp(probe.color_transfer,"arib-std-b67"))
            wprintf(L"Sony HDR transfer signalling detected. Standard color primaries, transfer,\n"
                    L"matrix, and range tags will be copied and validated after encoding.\n");
        if (probe.all_intra_checked && probe.all_intra)
            wprintf(L"Sony all-intra/XAVC S-I structure detected. The salvage transcode will\n"
                    L"force GOP 1 and validation will require every sampled output frame to be I-only.\n");
        else if (!probe.all_intra_checked)
            wprintf(L"WARNING: The reference GOP structure could not be classified reliably.\n"
                    L"Use --copy when exact Long GOP/all-intra preservation is required.\n");
        if (probe.field_order[0] && strcmp(probe.field_order,"unknown") &&
            strcmp(probe.field_order,"progressive")) {
            fwprintf(stderr,L"ERROR: The reference is interlaced (field order %hs). A safe matched\n"
                             L"interlaced encoder path is not available. The intermediate has been kept;\n"
                             L"retry with --copy to avoid silently making it progressive.\n",probe.field_order);
            return 1;
        }
        if (!probe.field_order[0] || !strcmp(probe.field_order,"unknown"))
            wprintf(L"WARNING: Reference field order is unknown; verify the result before relying on it.\n");
    }
    final_space_required=broken_size;
    if (config->output_mode==OUTPUT_ENCODE)
        final_space_required=broken_size>(~(U64)0)/2?~(U64)0:broken_size*2;
    wcscpy(final_dir,export_dir);
    if (!ensure_output_space(config->output_mode==OUTPUT_ENCODE?
                             L"video encoding plus the final MP4 mux":L"the final MP4",
                             final_dir,final_space_required,
                             config->batch_item?config->batch_source_dir:NULL)) return 1;
    if (config->batch_item) {
        if (_wcsicmp(config->export_dir,final_dir)) config->replace_final_confirmed=0;
        wcscpy(config->export_dir,final_dir);
    }
    if (_wcsicmp(final_dir,export_dir)) {
        if (!build_output_paths(final_dir,output_stem,throwaway,new_final,new_temp)) return 1;
        wcscpy(final,new_final); wcscpy(temporary,new_temp);
    }
    if (config->output_mode==OUTPUT_ENCODE &&
        (!append_suffix_path(temporary,L".encoder-test.MP4",test_output) ||
         !append_suffix_path(temporary,L".passlog",passlog))) {
        fwprintf(stderr,L"ERROR: Encoding-artifact path is too long.\n"); return 1;
    }
    if (output_collides_with_input(final,good) ||
        output_collides_with_input(final,broken) ||
        output_collides_with_input(temporary,good) ||
        output_collides_with_input(temporary,broken) ||
        (config->output_mode==OUTPUT_ENCODE &&
         (output_collides_with_input(test_output,good) ||
          output_collides_with_input(test_output,broken)))) {
        fwprintf(stderr,L"ERROR: A final output path would overwrite an input file.\n"); return 1;
    }
    if (!acquire_final_mutex(final)) return 1;
    if (!config->replace_final_confirmed && !confirm_replace_output(final,L"Final output")) return 1;
    if (!remove_existing_output(temporary,L"Temporary encoding output")) return 1;
    if (config->output_mode==OUTPUT_ENCODE &&
        !remove_existing_output(test_output,L"Encoder-test output")) return 1;
    if (resume_completed_intermediate(ffprobe,tool_dir,marker,good,broken,intermediate,
                                      marker_mode)!=1) {
        fwprintf(stderr,L"ERROR: An input or the completed intermediate changed before finalization.\n"
                         L"The intermediate has been kept; run recovery again before trusting it.\n");
        return 1;
    }

    if (config->output_mode==OUTPUT_COPY) {
        wprintf(L"\n1:1 mode copies recovered encoded packets without generation loss.\n"
                L"It remuxes them into the final MP4; it does not repair damage inside a media packet.\n");
        ok=run_stream_copy(selected_ffmpeg,selected_tool_dir,intermediate,temporary);
        if (ok) ok=validate_video_matches(ffprobe,tool_dir,temporary,&probe,1);
    } else {
        wprintf(L"\nSony codec-matched salvage mode is lossy. It matches the reference codec, nominal\n"
                L"bitrate, exact frame-rate rational, bit depth, chroma, and color metadata.\n");
        ok=run_encode_fallback_chain(ffmpeg,legacy_ffmpeg,ffprobe,tool_dir,legacy_tool_dir,
                                     good,intermediate,temporary,test_output,passlog,
                                     &probe,(int)config->encoder_mode,(int)config->ffmpeg_mode);
    }
    if (config->output_mode==OUTPUT_ENCODE) {
        DeleteFileW(test_output);
        remove_passlogs(passlog);
    }
    if (!ok) {
        DeleteFileW(temporary);
        fwprintf(stderr,L"ERROR: Finalization failed. The intermediate has been kept:\n  %ls\n",intermediate);
        return 1;
    }
    if (resume_completed_intermediate(ffprobe,tool_dir,marker,good,broken,intermediate,
                                      marker_mode)!=1) {
        fwprintf(stderr,L"ERROR: An input or the intermediate changed during finalization.\n"
                         L"The temporary output was rejected and the intermediate was kept.\n");
        DeleteFileW(temporary);
        return 1;
    }
    {
        int final_audio_probe=probe_audio_streams(ffprobe,tool_dir,temporary,&final_audio);
        if (intermediate_audio_available &&
            (final_audio_probe<0 || !matching_audio_streams(&intermediate_audio,&final_audio))) {
            fwprintf(stderr,L"ERROR: The final MP4 did not preserve every recovered audio stream.\n"
                             L"The intermediate has been kept.\n");
            DeleteFileW(temporary);
            return 1;
        }
        if (!intermediate_audio_available)
            wprintf(L"WARNING: Audio validation was skipped because the recovered source could not\n"
                    L"be inspected reliably. FFmpeg was still instructed to copy all audio streams.\n");
    }
    if (probe_video(ffprobe,tool_dir,temporary,&final_probe,0) && probe.level>0 &&
        final_probe.level>0 && probe.level!=final_probe.level)
        wprintf(L"WARNING: Encoder selected level %d while the reference reports level %d.\n"
                L"Codec, profile, rate, pixel format, and metadata still passed validation.\n",
                final_probe.level,probe.level);
    if (!MoveFileExW(temporary,final,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)) {
        print_win_error(L"Could not give the validated output its final name",GetLastError());
        fwprintf(stderr,L"The intermediate and validated temporary output were kept.\n");
        return 1;
    }
    if (!config->keep_intermediate) {
        if (DeleteFileW(intermediate)) {
            intermediate_kept=0;
            remove_completed_marker_best_effort(marker);
        } else {
            print_win_error(L"Could not discard the intermediate",GetLastError());
            wprintf(L"WARNING: Recovery succeeded, but the intermediate remains.\n");
        }
    }
    wprintf(L"\nSUCCESS\nFinal MP4: %ls\n",final);
    if (intermediate_kept) wprintf(L"Intermediate MP4: %ls\n",intermediate);
    else wprintf(L"Intermediate MP4: discarded after validation\n");
    return 0;
}

static int run_one_recovery(RecoveryConfig *config, const wchar_t *tool_dir,
                            const wchar_t *recovery_dir,
                            const wchar_t *legacy_ffmpeg,
                            const wchar_t *legacy_tool_dir) {
    wchar_t *path_memory=(wchar_t *)calloc(PATH_CAP*PATH_SLOTS,sizeof(wchar_t));
    int result;
    if (!path_memory) {
        fwprintf(stderr,L"ERROR: Not enough memory to start this recovery.\n");
        return 1;
    }
    wcscpy(path_memory,tool_dir);
    result=application_inner(config,path_memory,recovery_dir,legacy_ffmpeg,legacy_tool_dir);
    release_recovery_mutex();
    free(path_memory);
    return result;
}

static int application(RecoveryConfig *config) {
    wchar_t *session_memory=(wchar_t *)calloc(PATH_CAP*5,sizeof(wchar_t));
    wchar_t *session_root, *tool_root, *tool_dir, *recovery_dir, *legacy_ffmpeg;
    int result=1, cleaned;
    if (!session_memory) {
        fwprintf(stderr,L"ERROR: Not enough memory to start.\n");
        return 1;
    }
    session_root=session_memory;
    tool_root=session_memory+PATH_CAP;
    tool_dir=session_memory+PATH_CAP*2;
    recovery_dir=session_memory+PATH_CAP*3;
    legacy_ffmpeg=session_memory+PATH_CAP*4;
    if (!create_private_tool_session(session_root,tool_root)) goto done;
    wprintf(L"Preparing the private bundled toolkit...\n\n");
    if (!ensure_toolkit(tool_root) ||
        !path_join(tool_dir,PATH_CAP,tool_root,L"ffmpeg-9") ||
        !path_join(recovery_dir,PATH_CAP,tool_root,L"untrunc-a87f33a") ||
        !path_join(legacy_ffmpeg,PATH_CAP,tool_root,L"ffmpeg-8.exe")) goto cleanup;
    if (config->verify_only) {
        wprintf(L"\nSUCCESS: rsv-kit.exe and all 18 extracted files passed SHA-256 validation.\n");
        result=0;
        goto cleanup;
    }
    if (path_is_directory(config->broken)) {
        PathList batch;
        wchar_t output_dir[PATH_CAP];
        RecoveryConfig *item=NULL;
        wchar_t *batch_path_memory=NULL;
        size_t i, recovered=0, failed=0, existing_skipped=0;
        if (!enumerate_batch_inputs(config->broken,config->good,&batch)) goto cleanup;
        if (!batch.count) {
            fwprintf(stderr,L"ERROR: No corrupt-recording candidates were found in:\n  %ls\n",
                     config->broken);
            free_path_list(&batch);
            goto cleanup;
        }
        if (!validate_unique_batch_stems(&batch) ||
            !ensure_batch_output_directory(config,output_dir) ||
            !validate_batch_artifact_paths(config,&batch,output_dir,config->good)) {
            free_path_list(&batch);
            goto cleanup;
        }
        item=(RecoveryConfig *)malloc(sizeof(*item));
        batch_path_memory=(wchar_t *)calloc(PATH_CAP*4,sizeof(wchar_t));
        if (!item || !batch_path_memory) {
            fwprintf(stderr,L"ERROR: Not enough memory to start the batch.\n");
            free(item); free(batch_path_memory);
            free_path_list(&batch);
            goto cleanup;
        }
        wprintf(L"\nBatch snapshot: %Iu recording%ls, %Iu excluded file%ls.\n"
                L"Input folder (top level only): %ls\nOutput folder: %ls\n",
                batch.count,batch.count==1?L"":L"s",batch.skipped,
                batch.skipped==1?L"":L"s",config->broken,output_dir);
        for (i=0;i<batch.count;++i) {
            const wchar_t *name=wcsrchr(batch.items[i],L'\\');
            wchar_t *existing_stem=batch_path_memory;
            wchar_t *existing_intermediate=batch_path_memory+PATH_CAP;
            wchar_t *existing_final=batch_path_memory+PATH_CAP*2;
            wchar_t *existing_temporary=batch_path_memory+PATH_CAP*3;
            memcpy(item,config,sizeof(*item));
            wcscpy(item->broken,batch.items[i]);
            wcscpy(item->export_dir,output_dir);
            item->export_set=1;
            item->batch_item=1;
            item->replace_final_confirmed=0;
            wcscpy(item->batch_source_dir,config->broken);
            wprintf(L"\n============================================================\n"
                    L" Batch item %Iu of %Iu: %ls\n"
                    L"============================================================\n",
                    i+1,batch.count,name?name+1:batch.items[i]);
            if (!get_stem(item->broken,existing_stem,PATH_CAP) ||
                !build_output_paths(output_dir,existing_stem,existing_intermediate,
                                    existing_final,existing_temporary)) {
                fwprintf(stderr,L"BATCH ITEM FAILED: Derived output path is too long: %ls\n",
                         item->broken);
                ++failed;
                continue;
            }
            if (path_is_file(existing_final)) {
                wprintf(L"An existing final MP4 is already present:\n  %ls\n",existing_final);
                if (!ask_yes_no(L"Recover this item again and replace that MP4?",0)) {
                    ++existing_skipped;
                    continue;
                }
                item->replace_final_confirmed=1;
            }
            if (run_one_recovery(item,tool_dir,recovery_dir,legacy_ffmpeg,tool_root)) {
                ++failed;
                fwprintf(stderr,L"BATCH ITEM FAILED: %ls\n",batch.items[i]);
            } else ++recovered;
            if (item->export_set && path_is_directory(item->export_dir) &&
                !same_directory_object(item->export_dir,config->broken))
                wcscpy(output_dir,item->export_dir);
        }
        wprintf(L"\n============================================================\n"
                L" Batch complete: %Iu recovered, %Iu existing kept, %Iu failed, %Iu excluded\n"
                L"============================================================\n",
                recovered,existing_skipped,failed,batch.skipped);
        free(batch_path_memory);
        free(item);
        free_path_list(&batch);
        result=failed?1:0;
    } else result=run_one_recovery(config,tool_dir,recovery_dir,legacy_ffmpeg,tool_root);
cleanup:
    release_recovery_mutex();
    close_private_session_lock();
    cleaned=cleanup_private_tree(session_root);
    if (!cleaned) {
        fwprintf(stderr,L"WARNING: Could not completely remove the private toolkit directory:\n  %ls\n",
                 session_root);
        if (!result) result=1;
    }
done:
    free(session_memory);
    return result;
}

int main(int argc, char **argv) {
    WideArguments wide_args;
    RecoveryConfig *config;
    int result, menu_started=0;
    (void)argc; (void)argv;
    memset(&wide_args,0,sizeof(wide_args));
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdin),_O_U8TEXT);
    _setmode(_fileno(stdout),_O_U8TEXT);
    _setmode(_fileno(stderr),_O_U8TEXT);
    print_banner();
    if (!parse_wide_command_line(&wide_args)) {
        fwprintf(stderr,L"ERROR: Could not parse the Unicode command line.\n");
        return 2;
    }
    config=(RecoveryConfig *)calloc(1,sizeof(*config));
    if (!config) { free_wide_arguments(&wide_args); return 1; }
    if (!parse_options(&wide_args,config)) {
        free(config); free_wide_arguments(&wide_args); return 2;
    }
    free_wide_arguments(&wide_args);
    if (config->show_help) {
        print_help(); free(config); return 0;
    }
    if (config->show_license) {
        print_license_info(); free(config); return 0;
    }
    if (config->open_license_zip) {
        result=open_bundled_license_zip()?0:1; free(config); return result;
    }
    if (config->direct_menu) {
        menu_started=1;
        if (!interactive_menu(config)) { free(config); return 0; }
    } else if (!config->verify_only) {
        if (!config->broken[0] && !prompt_existing_file_or_directory(
            L"Corrupt Sony recording file (any extension) or folder:\n> ",config->broken)) {
            free(config); return 1;
        }
        if (!validate_recovery_inputs(config)) { free(config); return 2; }
        print_reference_requirement();
    }
    result=application(config);
    free(config);
    if (menu_started) {
        wchar_t line[8];
        wprintf(L"\nPress Enter to close..."); fflush(stdout);
        fgetws(line,(int)ARRAY_COUNT(line),stdin);
    }
    return result;
}

typedef enum {
    CANDIDATE_NVENC_MAX,
    CANDIDATE_QSV_MAX,
    CANDIDATE_AMF_MAX
} CandidateKind;

typedef struct {
    CandidateKind kind;
    const wchar_t *label;
    const wchar_t *encoder;
} EncoderCandidate;

typedef struct {
    int chroma;
    int depth;
} PixelSignature;

static PixelSignature pixel_signature(const char *format) {
    PixelSignature s;
    const char *chroma_marker=NULL, *depth_marker;
    s.chroma = 0;
    s.depth = 0;
    if (!format || !format[0]) return s;
    if ((chroma_marker=strstr(format,"420")) || !strcmp(format,"nv12") || !strcmp(format,"p010le") ||
        !strcmp(format,"p012le") || !strcmp(format,"p016le")) s.chroma = 420;
    else if ((chroma_marker=strstr(format,"422")) || !strcmp(format,"nv16") || !strcmp(format,"p210le") ||
             !strcmp(format,"p212le") || !strcmp(format,"p216le") ||
             !strcmp(format,"yuyv422") || !strcmp(format,"y210le")) s.chroma = 422;
    else if ((chroma_marker=strstr(format,"444")) || !strcmp(format,"nv24") ||
             !strcmp(format,"p410le") || !strcmp(format,"p412le")) s.chroma = 444;
    if (!strcmp(format,"nv12") || !strcmp(format,"nv16") || !strcmp(format,"yuyv422")) s.depth = 8;
    else if (!strcmp(format,"p016le") || !strcmp(format,"p216le")) s.depth = 16;
    else if (!strcmp(format,"p012le") || !strcmp(format,"p212le")) s.depth = 12;
    else if (!strcmp(format,"p412le")) s.depth = 12;
    else if (!strcmp(format,"p010le") || !strcmp(format,"p210le") || !strcmp(format,"y210le") ||
             !strcmp(format,"p410le")) s.depth = 10;
    else if (!strcmp(format,"nv24")) s.depth = 8;
    else if (chroma_marker) {
        depth_marker=chroma_marker+3;
        if (*depth_marker=='p') ++depth_marker;
        s.depth=(*depth_marker>='0' && *depth_marker<='9')?atoi(depth_marker):8;
    }
    return s;
}

static int matching_pixel_characteristics(const char *a, const char *b) {
    PixelSignature x = pixel_signature(a), y = pixel_signature(b);
    if (x.chroma && x.depth && y.chroma && y.depth)
        return x.chroma == y.chroma && x.depth == y.depth;
    return a[0] && b[0] && !strcmp(a,b);
}

static const char *software_pixel_format(const ProbeInfo *p) {
    if (!strcmp(p->pixel_format,"yuvj420p")) return "yuv420p";
    return p->pixel_format[0] ? p->pixel_format : NULL;
}

static int format_token_matches(const char *token, size_t length, const char *wanted,
                                PixelSignature signature) {
    char value[64];
    PixelSignature candidate;
    if (!length || length>=sizeof(value)) return 0;
    memcpy(value,token,length); value[length]=0;
    if (wanted && !strcmp(value,wanted)) return 2;
    candidate=pixel_signature(value);
    return candidate.chroma==signature.chroma && candidate.depth==signature.depth ? 1 : 0;
}

static int select_supported_pixel_format(const char *capture, const ProbeInfo *p,
                                         char selected[64]) {
    const char *cursor, *best=NULL;
    size_t best_length=0;
    PixelSignature wanted_signature=pixel_signature(p->pixel_format);
    const char *wanted=software_pixel_format(p);
    if (!capture || !wanted_signature.chroma || !wanted_signature.depth) return 0;
    cursor=strstr(capture,"Supported pixel formats:");
    if (!cursor) return 0;
    cursor+=strlen("Supported pixel formats:");
    for (;;) {
        const char *line_end=strpbrk(cursor,"\r\n");
        const char *scan, *end=line_end?line_end:cursor+strlen(cursor);
        scan=cursor;
        while (scan<end) {
            const char *token;
            size_t length;
            int match;
            while (scan<end && (*scan==' ' || *scan=='\t')) ++scan;
            token=scan;
            while (scan<end && *scan!=' ' && *scan!='\t') ++scan;
            length=(size_t)(scan-token);
            match=format_token_matches(token,length,wanted,wanted_signature);
            if (match==2) {
                if (length>=64) return 0;
                memcpy(selected,token,length); selected[length]=0;
                return 1;
            }
            if (match==1 && !best) { best=token; best_length=length; }
        }
        if (!line_end) break;
        cursor=line_end;
        while (*cursor=='\r' || *cursor=='\n') ++cursor;
        if (*cursor!=' ' && *cursor!='\t') break;
    }
    if (!best || best_length>=64) return 0;
    memcpy(selected,best,best_length); selected[best_length]=0;
    return 1;
}

static int select_encoder_pixel_format(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                                       const wchar_t *encoder, const ProbeInfo *p,
                                       char selected[64]) {
    const wchar_t *args[] = { NULL,L"-hide_banner",L"-h",NULL };
    wchar_t help_arg[96];
    char capture[CAPTURE_CAP];
    DWORD code=(DWORD)-1;
    if (_snwprintf(help_arg,ARRAY_COUNT(help_arg),L"encoder=%ls",encoder)<0) return 0;
    args[0]=ffmpeg; args[3]=help_arg;
    capture[0]=0;
    if (!run_capture(ffmpeg,args,(int)ARRAY_COUNT(args),tool_dir,capture,sizeof(capture),&code) || code!=0)
        return 0;
    return select_supported_pixel_format(capture,p,selected);
}

static int add_arg(const wchar_t **args, int *count, int cap, const wchar_t *value) {
    if (*count >= cap) return 0;
    args[(*count)++] = value;
    return 1;
}

static int add_pair(const wchar_t **args, int *count, int cap,
                    const wchar_t *option, const wchar_t *value) {
    return add_arg(args,count,cap,option) && add_arg(args,count,cap,value);
}

static int append_candidate_options(const EncoderCandidate *candidate, const ProbeInfo *p,
                                    int legacy_encoder,
                                    const wchar_t **args, int *n, int cap) {
    CandidateKind k = candidate->kind;
    if (k == CANDIDATE_NVENC_MAX) {
        if (!add_pair(args,n,cap,L"-preset",L"p7") ||
            !add_pair(args,n,cap,L"-tune",strcmp(p->codec,"h264")?L"uhq":L"hq") ||
            !add_pair(args,n,cap,L"-rc",L"vbr")) return 0;
        if (!add_pair(args,n,cap,L"-multipass",L"fullres") ||
            !add_pair(args,n,cap,L"-rc-lookahead",L"32") ||
            !add_pair(args,n,cap,L"-spatial-aq",L"1") ||
            !add_pair(args,n,cap,L"-temporal-aq",L"1") ||
            !add_pair(args,n,cap,L"-aq-strength",L"8") ||
            !add_pair(args,n,cap,L"-b_adapt",L"1")) return 0;
        /* The older-driver path supports p7 and the full-quality controls above,
           but its NVENC API rejects FFmpeg 9's explicit lookahead-level control. */
        if (!legacy_encoder &&
            !add_pair(args,n,cap,L"-lookahead_level",L"3")) return 0;
        return 1;
    }
    if (k == CANDIDATE_QSV_MAX) {
        if (!add_pair(args,n,cap,L"-preset",L"veryslow") ||
            !add_pair(args,n,cap,L"-low_power",L"0")) return 0;
        if (!strcmp(p->codec,"h264")) {
            if (!add_pair(args,n,cap,L"-look_ahead",L"1") ||
                !add_pair(args,n,cap,L"-look_ahead_depth",L"100") ||
                !add_pair(args,n,cap,L"-rdo",L"1") ||
                !add_pair(args,n,cap,L"-mbbrc",L"1") ||
                !add_pair(args,n,cap,L"-adaptive_i",L"1") ||
                !add_pair(args,n,cap,L"-adaptive_b",L"1") ||
                !add_pair(args,n,cap,L"-scenario",L"archive")) return 0;
        } else if (!strcmp(p->codec,"hevc")) {
            if (!add_pair(args,n,cap,L"-extbrc",L"1") ||
                !add_pair(args,n,cap,L"-look_ahead_depth",L"100") ||
                !add_pair(args,n,cap,L"-rdo",L"1") ||
                !add_pair(args,n,cap,L"-mbbrc",L"1") ||
                !add_pair(args,n,cap,L"-adaptive_i",L"1") ||
                !add_pair(args,n,cap,L"-adaptive_b",L"1") ||
                !add_pair(args,n,cap,L"-scenario",L"archive")) return 0;
        } else {
            if (!add_pair(args,n,cap,L"-extbrc",L"1") ||
                !add_pair(args,n,cap,L"-look_ahead_depth",L"100") ||
                !add_pair(args,n,cap,L"-adaptive_i",L"1") ||
                !add_pair(args,n,cap,L"-adaptive_b",L"1")) return 0;
        }
        return 1;
    }
    if (k == CANDIDATE_AMF_MAX) {
        const wchar_t *quality=legacy_encoder?L"quality":L"high_quality";
        if (!add_pair(args,n,cap,L"-usage",L"high_quality") ||
            !add_pair(args,n,cap,L"-quality",quality) ||
            !add_pair(args,n,cap,L"-rc",L"hqvbr") ||
            !add_pair(args,n,cap,L"-preanalysis",L"1") ||
            !add_pair(args,n,cap,L"-pa_lookahead_buffer_depth",L"41") ||
            !add_pair(args,n,cap,L"-pa_paq_mode",L"caq") ||
            !add_pair(args,n,cap,L"-pa_taq_mode",L"2") ||
            !add_pair(args,n,cap,L"-high_motion_quality_boost_enable",L"1")) return 0;
        return add_pair(args,n,cap,L"-vbaq",L"1");
    }
    return 0;
}

static int safe_codec_tag(const ProbeInfo *p) {
    if (!p->codec_tag[0]) return 0;
    if (!strcmp(p->codec,"hevc"))
        return !strcmp(p->codec_tag,"hvc1") || !strcmp(p->codec_tag,"hev1");
    if (!strcmp(p->codec,"h264")) return !strcmp(p->codec_tag,"avc1");
    return 0;
}

static const char *mapped_software_profile(const ProbeInfo *p) {
    PixelSignature s=pixel_signature(p->pixel_format);
    if (!strcmp(p->codec,"h264")) {
        if (s.chroma==444) return "high444";
        if (s.chroma==422) return "high422";
        if (s.chroma==420 && s.depth>8) return "high10";
        if (strstr(p->profile,"Baseline")) return "baseline";
        if (!strcmp(p->profile,"Main")) return "main";
        return "high";
    }
    if (!strcmp(p->codec,"hevc")) {
        if (s.chroma==420 && s.depth==8) return p->all_intra?"main-intra":"main";
        if (s.chroma==420 && s.depth==10) return p->all_intra?"main10-intra":"main10";
        if (s.chroma==420 && s.depth==12) return p->all_intra?"main12-intra":"main12";
        if (s.chroma==422 && s.depth==10) return p->all_intra?"main422-10-intra":"main422-10";
        if (s.chroma==422 && s.depth==12) return p->all_intra?"main422-12-intra":"main422-12";
        if (s.chroma==444 && s.depth==8) return p->all_intra?"main444-intra":"main444-8";
        if (s.chroma==444 && s.depth==10) return p->all_intra?"main444-10-intra":"main444-10";
        if (s.chroma==444 && s.depth==12) return p->all_intra?"main444-12-intra":"main444-12";
    }
    return NULL;
}

static const char *mapped_hardware_profile(const ProbeInfo *p, CandidateKind kind) {
    PixelSignature s=pixel_signature(p->pixel_format);
    /* Hardware profile spellings vary by FFmpeg wrapper and driver.  Use only
       stable 4:2:0 names; let chroma/depth plus preflight select Range Extension
       profiles for Sony 4:2:2 recordings. */
    if (!strcmp(p->codec,"h264")) {
        if (s.chroma!=420 || s.depth!=8) return NULL;
        if (strstr(p->profile,"Baseline"))
            return kind==CANDIDATE_AMF_MAX?"constrained_baseline":"baseline";
        if (!strcmp(p->profile,"Main")) return "main";
        return "high";
    }
    if (!strcmp(p->codec,"hevc")) {
        if (s.chroma==420 && s.depth==8) return "main";
        if (s.chroma==420 && s.depth==10) return "main10";
    }
    return NULL;
}

static int append_color_and_tag(const ProbeInfo *p, const wchar_t **args, int *n, int cap,
                                wchar_t range[32], wchar_t space[32], wchar_t transfer[32],
                                wchar_t primaries[32], wchar_t tag[16]) {
    if (color_value_known(p->color_range) && ascii_to_wide(p->color_range,range,32) &&
        !add_pair(args,n,cap,L"-color_range",range)) return 0;
    if (color_value_known(p->color_space) && ascii_to_wide(p->color_space,space,32) &&
        !add_pair(args,n,cap,L"-colorspace",space)) return 0;
    if (color_value_known(p->color_transfer) && ascii_to_wide(p->color_transfer,transfer,32) &&
        !add_pair(args,n,cap,L"-color_trc",transfer)) return 0;
    if (color_value_known(p->color_primaries) && ascii_to_wide(p->color_primaries,primaries,32) &&
        !add_pair(args,n,cap,L"-color_primaries",primaries)) return 0;
    if (safe_codec_tag(p) && ascii_to_wide(p->codec_tag,tag,16) &&
        !add_pair(args,n,cap,L"-tag:v",tag)) return 0;
    return 1;
}

static int run_hardware_command_ex(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                                   const wchar_t *input, const wchar_t *output,
                                   const ProbeInfo *p, const EncoderCandidate *candidate,
                                   int legacy_encoder, int preflight, const wchar_t *loglevel,
                                   char *capture, size_t capture_cap) {
    const wchar_t *args[128];
    char selected_pixel[64];
    const char *pixel;
    const char *fps_ascii = valid_rate(p->avg_frame_rate) ? p->avg_frame_rate : p->r_frame_rate;
    wchar_t bitrate[32], bufsize[32], fps[64], pixfmt[64];
    wchar_t profile_name[32];
    wchar_t range[32], space[32], transfer[32], primaries[32], tag[16];
    U64 doubled = p->video_bitrate > (~(U64)0)/2 ? ~(U64)0 : p->video_bitrate*2;
    DWORD code = (DWORD)-1;
    int n = 0;
    const char *profile_ascii=mapped_hardware_profile(p,candidate->kind);
    if (!select_encoder_pixel_format(ffmpeg,tool_dir,candidate->encoder,p,selected_pixel)) return 0;
    pixel=selected_pixel;
    if (!valid_rate(fps_ascii) || !p->video_bitrate ||
        !ascii_to_wide(pixel,pixfmt,ARRAY_COUNT(pixfmt)) ||
        !ascii_to_wide(fps_ascii,fps,ARRAY_COUNT(fps))) return 0;
    _snwprintf(bitrate,ARRAY_COUNT(bitrate),L"%I64u",p->video_bitrate);
    _snwprintf(bufsize,ARRAY_COUNT(bufsize),L"%I64u",doubled);
    add_arg(args,&n,ARRAY_COUNT(args),ffmpeg);
    add_arg(args,&n,ARRAY_COUNT(args),L"-hide_banner");
    add_pair(args,&n,ARRAY_COUNT(args),L"-loglevel",loglevel?loglevel:(preflight?L"error":L"warning"));
    add_arg(args,&n,ARRAY_COUNT(args),L"-nostdin");
    add_arg(args,&n,ARRAY_COUNT(args),L"-y");
    if (preflight) add_pair(args,&n,ARRAY_COUNT(args),L"-ss",L"0");
    else {
        add_pair(args,&n,ARRAY_COUNT(args),L"-fflags",L"+genpts");
        add_pair(args,&n,ARRAY_COUNT(args),L"-err_detect",L"ignore_err");
    }
    /* Preserve coded dimensions and the camera's display matrix.  FFmpeg's
       default autorotation would turn a tagged 3840x2160 portrait clip into
       coded 2160x3840 video during every hardware preflight and encode. */
    add_arg(args,&n,ARRAY_COUNT(args),L"-noautorotate");
    add_pair(args,&n,ARRAY_COUNT(args),L"-i",input);
    add_pair(args,&n,ARRAY_COUNT(args),L"-map",L"0:v:0");
    if (preflight) {
        add_pair(args,&n,ARRAY_COUNT(args),L"-frames:v",L"3");
    }
    add_arg(args,&n,ARRAY_COUNT(args),L"-an");
    add_arg(args,&n,ARRAY_COUNT(args),L"-sn");
    add_arg(args,&n,ARRAY_COUNT(args),L"-dn");
    add_pair(args,&n,ARRAY_COUNT(args),L"-c:v",candidate->encoder);
    if (!append_candidate_options(candidate,p,legacy_encoder,args,&n,ARRAY_COUNT(args))) return 0;
    if (profile_ascii && ascii_to_wide(profile_ascii,profile_name,ARRAY_COUNT(profile_name)))
        add_pair(args,&n,ARRAY_COUNT(args),L"-profile:v",profile_name);
    add_pair(args,&n,ARRAY_COUNT(args),L"-b:v",bitrate);
    add_pair(args,&n,ARRAY_COUNT(args),L"-maxrate",bitrate);
    add_pair(args,&n,ARRAY_COUNT(args),L"-bufsize",bufsize);
    add_pair(args,&n,ARRAY_COUNT(args),L"-r",fps);
    add_pair(args,&n,ARRAY_COUNT(args),L"-fps_mode",L"cfr");
    if (p->all_intra) {
        add_pair(args,&n,ARRAY_COUNT(args),L"-g",L"1");
        add_pair(args,&n,ARRAY_COUNT(args),L"-bf",L"0");
    }
    add_pair(args,&n,ARRAY_COUNT(args),L"-pix_fmt",pixfmt);
    if (!append_color_and_tag(p,args,&n,ARRAY_COUNT(args),range,space,transfer,primaries,tag)) return 0;
    add_pair(args,&n,ARRAY_COUNT(args),L"-movflags",L"+faststart");
    add_arg(args,&n,ARRAY_COUNT(args),output);
    if (capture)
        return run_capture(ffmpeg,args,n,tool_dir,capture,capture_cap,&code) && code==0;
    return run_process(ffmpeg,args,n,tool_dir,!preflight,&code) && code==0;
}

static int run_hardware_command(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                                const wchar_t *input, const wchar_t *output,
                                const ProbeInfo *p, const EncoderCandidate *candidate,
                                int legacy_encoder, int preflight) {
    return run_hardware_command_ex(ffmpeg,tool_dir,input,output,p,candidate,
                                   legacy_encoder,preflight,
                                   NULL,NULL,0);
}

static U64 gcd_u64(U64 a, U64 b) {
    while (b) { U64 remainder=a%b; a=b; b=remainder; }
    return a;
}

static int rate_parts(const char *rate, U64 *numerator, U64 *denominator) {
    char *middle, *end;
    U64 n, d, divisor;
    if (!valid_rate(rate)) return 0;
    n=_strtoui64(rate,&middle,10);
    d=_strtoui64(middle+1,&end,10);
    if (!n || !d) return 0;
    divisor=gcd_u64(n,d);
    *numerator=n/divisor;
    *denominator=d/divisor;
    return 1;
}

static int aspect_parts(const char *aspect, U64 *numerator, U64 *denominator) {
    char *middle, *end;
    U64 n, d, divisor;
    if (!aspect || !*aspect) return 0;
    n=_strtoui64(aspect,&middle,10);
    if (!n || middle==aspect || *middle!=':') return 0;
    d=_strtoui64(middle+1,&end,10);
    if (!d || (*end && *end!='\r' && *end!='\n')) return 0;
    divisor=gcd_u64(n,d);
    *numerator=n/divisor;
    *denominator=d/divisor;
    return 1;
}

static int matching_rates(const ProbeInfo *a, const ProbeInfo *b) {
    const char *ar=valid_rate(a->avg_frame_rate)?a->avg_frame_rate:a->r_frame_rate;
    const char *br=valid_rate(b->avg_frame_rate)?b->avg_frame_rate:b->r_frame_rate;
    U64 an, ad, bn, bd;
    return rate_parts(ar,&an,&ad) && rate_parts(br,&bn,&bd) && an==bn && ad==bd;
}

static int matching_sample_aspect_ratios(const ProbeInfo *a, const ProbeInfo *b) {
    U64 an, ad, bn, bd;
    if (!aspect_parts(a->sample_aspect_ratio,&an,&ad)) return 1;
    return aspect_parts(b->sample_aspect_ratio,&bn,&bd) && an==bn && ad==bd;
}

static int matching_known_color(const char *expected, const char *actual) {
    return !color_value_known(expected) || !strcmp(expected,actual);
}

enum {
    PROFILE_CLASS_UNKNOWN,
    PROFILE_CLASS_H264_BASELINE,
    PROFILE_CLASS_H264_MAIN,
    PROFILE_CLASS_H264_HIGH,
    PROFILE_CLASS_H264_HIGH10,
    PROFILE_CLASS_H264_HIGH422,
    PROFILE_CLASS_H264_HIGH444,
    PROFILE_CLASS_HEVC_MAIN,
    PROFILE_CLASS_HEVC_MAIN10,
    PROFILE_CLASS_HEVC_MAIN422,
    PROFILE_CLASS_HEVC_MAIN444
};

static int normalized_profile_class(const ProbeInfo *p) {
    PixelSignature s=pixel_signature(p->pixel_format);
    if (!strcmp(p->codec,"h264")) {
        if (s.chroma==444) return PROFILE_CLASS_H264_HIGH444;
        if (s.chroma==422) return PROFILE_CLASS_H264_HIGH422;
        if (s.chroma==420 && s.depth>8) return PROFILE_CLASS_H264_HIGH10;
        if (strstr(p->profile,"Baseline")) return PROFILE_CLASS_H264_BASELINE;
        if (!strcmp(p->profile,"Main")) return PROFILE_CLASS_H264_MAIN;
        if (strstr(p->profile,"High")) return PROFILE_CLASS_H264_HIGH;
    } else if (!strcmp(p->codec,"hevc")) {
        if (s.chroma==444) return PROFILE_CLASS_HEVC_MAIN444;
        if (s.chroma==422) return PROFILE_CLASS_HEVC_MAIN422;
        if (s.chroma==420 && s.depth>8) return PROFILE_CLASS_HEVC_MAIN10;
        if (s.chroma==420 && s.depth==8) return PROFILE_CLASS_HEVC_MAIN;
    }
    return PROFILE_CLASS_UNKNOWN;
}

static int matching_profiles(const ProbeInfo *expected, const ProbeInfo *actual) {
    int expected_class, actual_class;
    if (!strcmp(expected->profile,actual->profile)) return 1;
    expected_class=normalized_profile_class(expected);
    actual_class=normalized_profile_class(actual);
    return expected_class!=PROFILE_CLASS_UNKNOWN && expected_class==actual_class;
}

static int normalized_rotation(int rotation) {
    rotation%=360;
    return rotation<0?rotation+360:rotation;
}

static int validate_video_matches(const wchar_t *ffprobe, const wchar_t *tool_dir,
                                  const wchar_t *file, const ProbeInfo *reference,
                                  int validation_level) {
    ProbeInfo actual;
    U64 size;
    if (!get_file_size(file,&size) || !size || !probe_video(ffprobe,tool_dir,file,&actual,0))
        return 0;
    if (strcmp(actual.codec,reference->codec)) {
        fwprintf(stderr,L"ERROR: Output codec is %hs, expected %hs.\n",actual.codec,reference->codec);
        return 0;
    }
    if ((reference->width && actual.width!=reference->width) ||
        (reference->height && actual.height!=reference->height)) {
        fwprintf(stderr,L"ERROR: Output dimensions changed from %dx%d to %dx%d.\n",
                 reference->width,reference->height,actual.width,actual.height);
        return 0;
    }
    if (validation_level>=1 && !matching_sample_aspect_ratios(reference,&actual)) {
        fwprintf(stderr,L"ERROR: Output sample aspect ratio %hs does not match reference %hs.\n",
                 actual.sample_aspect_ratio,reference->sample_aspect_ratio);
        return 0;
    }
    if (validation_level>=1 && reference->pixel_format[0] &&
        !matching_pixel_characteristics(reference->pixel_format,actual.pixel_format)) {
        fwprintf(stderr,L"ERROR: Output pixel format %hs does not preserve %hs bit depth/chroma.\n",
                 actual.pixel_format,reference->pixel_format);
        return 0;
    }
    if (validation_level>=1 &&
        normalized_rotation(reference->has_display_rotation?reference->display_rotation:0)!=
        normalized_rotation(actual.has_display_rotation?actual.display_rotation:0)) {
        fwprintf(stderr,L"ERROR: Output display rotation is %d degrees, expected %d degrees.\n",
                 actual.has_display_rotation?actual.display_rotation:0,
                 reference->has_display_rotation?reference->display_rotation:0);
        return 0;
    }
    if (validation_level>=2) {
        if (!matching_rates(reference,&actual)) {
            fwprintf(stderr,L"ERROR: Output frame rate %hs does not match reference %hs.\n",
                     valid_rate(actual.avg_frame_rate)?actual.avg_frame_rate:actual.r_frame_rate,
                     valid_rate(reference->avg_frame_rate)?reference->avg_frame_rate:reference->r_frame_rate);
            return 0;
        }
        if (safe_codec_tag(reference) && strcmp(reference->codec_tag,actual.codec_tag)) {
            fwprintf(stderr,L"ERROR: Output codec tag %hs does not match reference %hs.\n",
                     actual.codec_tag,reference->codec_tag);
            return 0;
        }
        if (reference->profile[0] && strcmp(reference->profile,"unknown") &&
            !matching_profiles(reference,&actual)) {
            fwprintf(stderr,L"ERROR: Output profile %hs does not match reference %hs.\n",
                     actual.profile,reference->profile);
            return 0;
        }
        if (!matching_known_color(reference->color_range,actual.color_range) ||
            !matching_known_color(reference->color_space,actual.color_space) ||
            !matching_known_color(reference->color_transfer,actual.color_transfer) ||
            !matching_known_color(reference->color_primaries,actual.color_primaries)) {
            fwprintf(stderr,L"ERROR: Output color metadata does not match the reference.\n");
            return 0;
        }
        if (reference->all_intra_checked && reference->all_intra) {
            if (!probe_frame_structure(ffprobe,tool_dir,file,&actual) ||
                !actual.all_intra_checked || !actual.all_intra) {
                fwprintf(stderr,L"ERROR: Output does not preserve the reference all-intra/GOP-1 structure.\n");
                return 0;
            }
        }
        if (reference->field_order[0] && strcmp(reference->field_order,"unknown") &&
            strcmp(reference->field_order,actual.field_order)) {
            fwprintf(stderr,L"ERROR: Output field order %hs does not match reference %hs.\n",
                     actual.field_order,reference->field_order);
            return 0;
        }
    }
    return 1;
}

static int append_suffix_path(const wchar_t *base, const wchar_t *suffix,
                              wchar_t out[PATH_CAP]) {
    if (wcslen(base)+wcslen(suffix)+1 > PATH_CAP) return 0;
    wcscpy(out,base);
    wcscat(out,suffix);
    return 1;
}

static void remove_passlogs(const wchar_t *prefix) {
    wchar_t path[PATH_CAP];
    if (append_suffix_path(prefix,L"-0.log",path)) DeleteFileW(path);
    if (append_suffix_path(prefix,L"-0.log.temp",path)) DeleteFileW(path);
    if (append_suffix_path(prefix,L"-0.log.mbtree",path)) DeleteFileW(path);
    if (append_suffix_path(prefix,L"-0.log.mbtree.temp",path)) DeleteFileW(path);
    if (append_suffix_path(prefix,L"-0.log.cutree",path)) DeleteFileW(path);
    if (append_suffix_path(prefix,L"-0.log.cutree.temp",path)) DeleteFileW(path);
}

static int run_software_pass(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                             const wchar_t *input, const wchar_t *output,
                             const wchar_t *passlog, const ProbeInfo *p, int pass) {
    const wchar_t *args[128];
    const wchar_t *encoder;
    char selected_pixel[64];
    const char *pixel;
    const char *fps_ascii = valid_rate(p->avg_frame_rate) ? p->avg_frame_rate : p->r_frame_rate;
    wchar_t bitrate[32], bufsize[32], fps[64], pixfmt[64], pass_number[4];
    wchar_t profile_name[32];
    wchar_t range[32], space[32], transfer[32], primaries[32], tag[16];
    U64 doubled = p->video_bitrate > (~(U64)0)/2 ? ~(U64)0 : p->video_bitrate*2;
    DWORD code = (DWORD)-1;
    int n = 0;
    const char *profile_ascii=mapped_software_profile(p);
    if (!strcmp(p->codec,"h264")) encoder=L"libx264";
    else if (!strcmp(p->codec,"hevc")) encoder=L"libx265";
    else return 0;
    if (!select_encoder_pixel_format(ffmpeg,tool_dir,encoder,p,selected_pixel)) return 0;
    pixel=selected_pixel;
    if (!valid_rate(fps_ascii) || !p->video_bitrate ||
        !ascii_to_wide(pixel,pixfmt,ARRAY_COUNT(pixfmt)) ||
        !ascii_to_wide(fps_ascii,fps,ARRAY_COUNT(fps))) return 0;
    _snwprintf(bitrate,ARRAY_COUNT(bitrate),L"%I64u",p->video_bitrate);
    _snwprintf(bufsize,ARRAY_COUNT(bufsize),L"%I64u",doubled);
    _snwprintf(pass_number,ARRAY_COUNT(pass_number),L"%d",pass);
    add_arg(args,&n,ARRAY_COUNT(args),ffmpeg);
    add_arg(args,&n,ARRAY_COUNT(args),L"-hide_banner");
    add_pair(args,&n,ARRAY_COUNT(args),L"-loglevel",L"warning");
    add_arg(args,&n,ARRAY_COUNT(args),L"-nostdin");
    add_arg(args,&n,ARRAY_COUNT(args),L"-y");
    add_pair(args,&n,ARRAY_COUNT(args),L"-fflags",L"+genpts");
    add_pair(args,&n,ARRAY_COUNT(args),L"-err_detect",L"ignore_err");
    add_arg(args,&n,ARRAY_COUNT(args),L"-noautorotate");
    add_pair(args,&n,ARRAY_COUNT(args),L"-i",input);
    add_pair(args,&n,ARRAY_COUNT(args),L"-map",L"0:v:0");
    add_pair(args,&n,ARRAY_COUNT(args),L"-c:v",encoder);
    add_pair(args,&n,ARRAY_COUNT(args),L"-preset",L"placebo");
    if (!strcmp(p->codec,"h264"))
        add_pair(args,&n,ARRAY_COUNT(args),L"-fastfirstpass",L"0");
    else add_pair(args,&n,ARRAY_COUNT(args),L"-x265-params",L"slow-firstpass=1");
    if (profile_ascii && ascii_to_wide(profile_ascii,profile_name,ARRAY_COUNT(profile_name)))
        add_pair(args,&n,ARRAY_COUNT(args),L"-profile:v",profile_name);
    add_pair(args,&n,ARRAY_COUNT(args),L"-b:v",bitrate);
    add_pair(args,&n,ARRAY_COUNT(args),L"-maxrate",bitrate);
    add_pair(args,&n,ARRAY_COUNT(args),L"-bufsize",bufsize);
    add_pair(args,&n,ARRAY_COUNT(args),L"-r",fps);
    add_pair(args,&n,ARRAY_COUNT(args),L"-fps_mode",L"cfr");
    if (p->all_intra) {
        add_pair(args,&n,ARRAY_COUNT(args),L"-g",L"1");
        add_pair(args,&n,ARRAY_COUNT(args),L"-keyint_min",L"1");
        add_pair(args,&n,ARRAY_COUNT(args),L"-bf",L"0");
        add_pair(args,&n,ARRAY_COUNT(args),L"-sc_threshold",L"0");
    }
    add_pair(args,&n,ARRAY_COUNT(args),L"-pix_fmt",pixfmt);
    if (!append_color_and_tag(p,args,&n,ARRAY_COUNT(args),range,space,transfer,primaries,tag)) return 0;
    add_pair(args,&n,ARRAY_COUNT(args),L"-pass",pass_number);
    add_pair(args,&n,ARRAY_COUNT(args),L"-passlogfile",passlog);
    if (pass==1) {
        add_arg(args,&n,ARRAY_COUNT(args),L"-an");
        add_arg(args,&n,ARRAY_COUNT(args),L"-sn");
        add_arg(args,&n,ARRAY_COUNT(args),L"-dn");
        add_pair(args,&n,ARRAY_COUNT(args),L"-f",L"null");
    } else {
        add_arg(args,&n,ARRAY_COUNT(args),L"-an");
        add_arg(args,&n,ARRAY_COUNT(args),L"-sn");
        add_arg(args,&n,ARRAY_COUNT(args),L"-dn");
        add_pair(args,&n,ARRAY_COUNT(args),L"-movflags",L"+faststart");
    }
    add_arg(args,&n,ARRAY_COUNT(args),output);
    return run_process(ffmpeg,args,n,tool_dir,1,&code) && code==0;
}

static int run_software_two_pass(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                                 const wchar_t *input, const wchar_t *output,
                                 const wchar_t *passlog, const ProbeInfo *p) {
    int ok;
    wprintf(L"\nUsing the codec-matched maximum-quality two-pass software encoder.\n"
            L"This can be extremely slow.\n");
    remove_passlogs(passlog);
    wprintf(L"\nSoftware pass 1 of 2:\n");
    ok = run_software_pass(ffmpeg,tool_dir,input,L"NUL",passlog,p,1);
    if (ok) {
        wprintf(L"\nSoftware pass 2 of 2:\n");
        ok = run_software_pass(ffmpeg,tool_dir,input,output,passlog,p,2);
    }
    remove_passlogs(passlog);
    return ok;
}

static int build_candidates(const ProbeInfo *p, EncoderCandidate out[3]) {
    const wchar_t *nv, *qsv, *amf;
    if (!strcmp(p->codec,"h264")) {
        nv=L"h264_nvenc"; qsv=L"h264_qsv"; amf=L"h264_amf";
    } else if (!strcmp(p->codec,"hevc")) {
        nv=L"hevc_nvenc"; qsv=L"hevc_qsv"; amf=L"hevc_amf";
    } else return 0;
    out[0].kind=CANDIDATE_NVENC_MAX;
    out[0].label=L"NVIDIA NVENC (maximum quality)";
    out[0].encoder=nv;
    out[1].kind=CANDIDATE_QSV_MAX;
    out[1].label=L"Intel Quick Sync (maximum quality)";
    out[1].encoder=qsv;
    out[2].kind=CANDIDATE_AMF_MAX;
    out[2].label=L"AMD AMF (maximum quality)";
    out[2].encoder=amf;
    return 3;
}

static int candidate_matches_encoder_mode(CandidateKind kind, EncoderMode mode) {
    if (mode==ENCODER_AUTO) return 1;
    if (mode==ENCODER_NVIDIA) return kind==CANDIDATE_NVENC_MAX;
    if (mode==ENCODER_AMD) return kind==CANDIDATE_AMF_MAX;
    if (mode==ENCODER_INTEL) return kind==CANDIDATE_QSV_MAX;
    return 0;
}

static int diagnostic_reports_backend_unavailable(CandidateKind kind,
                                                  const char *diagnostic) {
    if (!diagnostic || !diagnostic[0]) return 0;
    if (kind==CANDIDATE_NVENC_MAX)
        return strstr(diagnostic,"Driver does not support the required nvenc API version")!=NULL ||
               strstr(diagnostic,"minimum required Nvidia driver")!=NULL ||
               strstr(diagnostic,"Cannot load libnvidia-encode")!=NULL;
    if (kind==CANDIDATE_QSV_MAX)
        return strstr(diagnostic,"current mfx implementation is not supported")!=NULL ||
               strstr(diagnostic,"Error creating a MFX session")!=NULL;
    if (kind==CANDIDATE_AMF_MAX)
        return strstr(diagnostic,"DLL amfrt64.dll failed to open")!=NULL ||
               strstr(diagnostic,"Failed to create  hardware device context (AMF)")!=NULL;
    return 0;
}

static int run_software_finalization(const wchar_t *ffmpeg, const wchar_t *ffprobe,
                                     const wchar_t *tool_dir, const wchar_t *intermediate,
                                     const wchar_t *temporary, const wchar_t *video_output,
                                     const wchar_t *passlog, const ProbeInfo *p) {
    int ok;
    DeleteFileW(video_output);
    DeleteFileW(temporary);
    ok=run_software_two_pass(ffmpeg,tool_dir,intermediate,video_output,passlog,p) &&
       validate_video_matches(ffprobe,tool_dir,video_output,p,2);
    if (!ok) {
        DeleteFileW(video_output);
        return 0;
    }
    wprintf(L"\nVideo encoding passed validation. Copying every recovered audio stream\n"
            L"into the final temporary MP4 without re-encoding it.\n");
    ok=mux_encoded_video_with_audio(ffmpeg,tool_dir,video_output,intermediate,temporary);
    DeleteFileW(video_output);
    if (!ok) {
        fwprintf(stderr,L"ERROR: Video encoding succeeded, but the recovered audio streams\n"
                         L"could not be copied into MP4. No other video encoder will be tried.\n");
        return 0;
    }
    return validate_video_matches(ffprobe,tool_dir,temporary,p,2);
}


static int run_encode_fallback_chain(const wchar_t *ffmpeg,
                                     const wchar_t *legacy_ffmpeg,
                                     const wchar_t *ffprobe,
                                     const wchar_t *tool_dir,
                                     const wchar_t *legacy_tool_dir,
                                     const wchar_t *good,
                                     const wchar_t *intermediate,
                                     const wchar_t *temporary,
                                     const wchar_t *test_output,
                                     const wchar_t *passlog,
                                     const ProbeInfo *p, int encoder_mode_value,
                                     int ffmpeg_mode_value) {
    EncoderCandidate candidates[3];
    EncoderMode encoder_mode=(EncoderMode)encoder_mode_value;
    FFmpegMode ffmpeg_mode=(FFmpegMode)ffmpeg_mode_value;
    const wchar_t *software_ffmpeg=ffmpeg_mode==FFMPEG_8?legacy_ffmpeg:ffmpeg;
    const wchar_t *software_tool_dir=ffmpeg_mode==FFMPEG_8?legacy_tool_dir:tool_dir;
    int count = build_candidates(p,candidates), i;
    if (!count) {
        fwprintf(stderr,L"ERROR: Sony MP4 salvage encoding supports AVC/H.264 and HEVC/H.265.\n"
                         L"The reference codec is '%hs'. Use --copy to preserve it without re-encoding.\n",p->codec);
        return 0;
    }
    if (encoder_mode==ENCODER_SOFTWARE) {
        return run_software_finalization(software_ffmpeg,ffprobe,software_tool_dir,
                                         intermediate,temporary,test_output,passlog,p);
    }
    if (encoder_mode!=ENCODER_AUTO) {
        wprintf(L"\n%ls was selected. FFmpeg selection: %ls.\n",
                encoder_mode_name(encoder_mode),ffmpeg_mode_name(ffmpeg_mode));
    }
    for (i=0;i<count;++i) {
        int variant;
        if (!candidate_matches_encoder_mode(candidates[i].kind,encoder_mode)) continue;
        DeleteFileW(test_output);
        for (variant=0;variant<2;++variant) {
            const wchar_t *encoder_ffmpeg;
            const wchar_t *encoder_tool_dir;
            if (ffmpeg_mode==FFMPEG_9 && variant==1) continue;
            if (ffmpeg_mode==FFMPEG_8 && variant==0) continue;
            encoder_ffmpeg=variant?legacy_ffmpeg:ffmpeg;
            encoder_tool_dir=variant?legacy_tool_dir:tool_dir;
            char diagnostic[CAPTURE_CAP];
            int command_ok, validation_ok=0;
            wprintf(variant?
                    L"\nRetrying %ls with FFmpeg 8's highest older-GPU settings...\n":
                    L"\nTesting %ls with FFmpeg 9 at maximum quality...\n",
                    candidates[i].label);
            DeleteFileW(test_output);
            diagnostic[0]=0;
            command_ok=run_hardware_command_ex(encoder_ffmpeg,encoder_tool_dir,good,
                                               test_output,p,&candidates[i],variant,1,L"error",
                                               diagnostic,sizeof(diagnostic));
            if (command_ok)
                validation_ok=validate_video_matches(ffprobe,tool_dir,test_output,p,2);
            if (!command_ok || !validation_ok) {
                DeleteFileW(test_output);
                if (diagnostic[0]) fwprintf(stderr,L"FFmpeg diagnostic:\n%hs\n",diagnostic);
                if (!command_ok &&
                    diagnostic_reports_backend_unavailable(candidates[i].kind,diagnostic))
                    wprintf(L"That backend cannot start on this FFmpeg/driver combination.\n");
                else if (command_ok)
                    wprintf(L"The encoded test did not match the reference.\n");
                else wprintf(L"The maximum-quality encoder attempt failed.\n");
                if (ffmpeg_mode==FFMPEG_AUTO && !variant)
                    wprintf(L"Trying the same hardware encoder with bundled FFmpeg 8 next.\n");
                else
                    wprintf(L"Trying the next maximum-quality hardware encoder.\n");
                continue;
            }
            DeleteFileW(test_output);
            wprintf(L"Selected %ls through FFmpeg %ls.\n",candidates[i].label,
                    variant?L"8":L"9");
            DeleteFileW(temporary);
            if (!run_hardware_command(encoder_ffmpeg,encoder_tool_dir,intermediate,
                                      test_output,p,&candidates[i],variant,0) ||
                !validate_video_matches(ffprobe,tool_dir,test_output,p,2)) {
                DeleteFileW(test_output);
                wprintf(L"That encoder failed on the recovered stream; %ls\n",
                        ffmpeg_mode==FFMPEG_AUTO && !variant?
                            L"retrying the same encoder through FFmpeg 8.":
                            L"trying the next hardware encoder.");
                continue;
            }
            wprintf(L"\nVideo encoding passed validation. Copying every recovered audio stream\n"
                    L"with FFmpeg %ls into the final temporary MP4 without re-encoding it.\n",
                    ffmpeg_mode==FFMPEG_8?L"8":L"9");
            if (!mux_encoded_video_with_audio(software_ffmpeg,software_tool_dir,test_output,
                                               intermediate,temporary)) {
                DeleteFileW(test_output);
                fwprintf(stderr,L"ERROR: Video encoding succeeded, but the recovered audio streams\n"
                                 L"could not be copied into MP4. No other video encoder will be tried.\n");
                return 0;
            }
            DeleteFileW(test_output);
            return validate_video_matches(ffprobe,tool_dir,temporary,p,2);
        }
    }
    DeleteFileW(temporary);
    wprintf(L"\nAll selected NVENC, Quick Sync, and AMF paths were unavailable.\n"
            L"Falling back to codec-matched maximum-quality software encoding with FFmpeg %ls.\n"
            L"Updating the graphics driver may restore hardware encoding on a future run.\n",
            ffmpeg_mode==FFMPEG_8?L"8":L"9");
    return run_software_finalization(software_ffmpeg,ffprobe,software_tool_dir,
                                     intermediate,temporary,test_output,passlog,p);
}

static int run_stream_copy(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                           const wchar_t *intermediate, const wchar_t *temporary) {
    const wchar_t *args[] = {
        NULL,L"-hide_banner",L"-nostdin",L"-y",L"-fflags",L"+genpts",
        L"-err_detect",L"ignore_err",L"-i",NULL,L"-map",L"0:v:0",
        L"-map",L"0:a?",L"-c",L"copy",L"-movflags",L"+faststart",NULL
    };
    DWORD code = (DWORD)-1;
    args[0]=ffmpeg; args[9]=intermediate; args[18]=temporary;
    return run_process(ffmpeg,args,(int)ARRAY_COUNT(args),tool_dir,1,&code) && code==0;
}

static int mux_encoded_video_with_audio(const wchar_t *ffmpeg, const wchar_t *tool_dir,
                                        const wchar_t *encoded_video,
                                        const wchar_t *recovered_source,
                                        const wchar_t *temporary) {
    const wchar_t *args[] = {
        NULL,L"-hide_banner",L"-nostdin",L"-y",L"-i",NULL,
        L"-fflags",L"+genpts",L"-err_detect",L"ignore_err",L"-i",NULL,
        L"-map",L"0:v:0",L"-map",L"1:a?",L"-c",L"copy",
        L"-movflags",L"+faststart",NULL
    };
    DWORD code=(DWORD)-1;
    args[0]=ffmpeg; args[5]=encoded_video; args[11]=recovered_source;
    args[20]=temporary;
    return run_process(ffmpeg,args,(int)ARRAY_COUNT(args),tool_dir,1,&code) && code==0;
}
typedef struct {
    const wchar_t *name;
    const char *sha256;
    U64 size;
} ExpectedFile;

static const char *KIT_SHA256 =
    "bb6e7dc54794e2aaddad35854354e6f35de319580fd18cb092060f2c81c6a364";

static const ExpectedFile FFMPEG9_PAYLOAD[] = {
    { L"avcodec-63.dll",   "26c8a528ae31323440c093fc2da209b7e3701fdc3a1bd1af88952831542784c5", 97922560ULL },
    { L"avdevice-63.dll",  "ee5c232ad7fe54a1c7dad3c6210883a46f07ebc6dd4d4da74c39856476157a9e", 6548992ULL },
    { L"avfilter-12.dll",  "943319e100c980ad47f88d08ab589244dc56740e34a2d342ab620e8d411364e8", 103114240ULL },
    { L"avformat-63.dll",  "7c41bd95da7ead42e53ca93ff1c6f721bead0beedd156aa10a2027dafe8923ae", 20253184ULL },
    { L"avutil-61.dll",    "b8c34139adb91ecad883bbf1deb57eeee752deee490d11d464bad6be01d83e3d", 3160576ULL },
    { L"ffmpeg.exe",       "a5a39c26af5925b33d277e12fa338d68380d94a06c3b0b5184018226bf89e2f1", 632832ULL },
    { L"ffprobe.exe",      "35dab4c6bee96f80632d0759922d1b21e61a71fcad4fe1f2eb49a86bb2680fc5", 230400ULL },
    { L"swresample-7.dll", "1dc803e4b2c54f12ed9298e4cfb8436a3eefb69132574c27c002c3abb840e93f", 486912ULL },
    { L"swscale-10.dll",   "8a69ca5328b6765b75ff50571413011f9300593f43c63db1b256e3d8b2f7bf13", 2421760ULL }
};

static const ExpectedFile UNTRUNC_PAYLOAD[] = {
    { L"AVCODEC-57.DLL",      "63d6aaa8ade3cc0449f4aadff105b3622f0d6a7215681dbf3bd707223878c1da", 24300544ULL },
    { L"AVFORMAT-57.DLL",     "55b8871102a54728b76e61d18bd2739d32cd650605fca27b3304bbe0437e3eec", 2787328ULL },
    { L"AVUTIL-55.DLL",       "c11b92d817529d53006eb67e09fafe15feb3870d700209570d2c63e49ec3cc9f", 663552ULL },
    { L"LIBGCC_S_SEH-1.DLL",  "eeda86410a82012a22b47f73d63c9e93667b7ed19e0b4aa22bcd02aed2215c66", 150196ULL },
    { L"LIBSTDC++-6.DLL",     "e41b6010e168f5ea5c62b110d90dbc8274f0694015821ba54211e365c91c68a6", 2462716ULL },
    { L"LIBWINPTHREAD-1.DLL", "5c978176fd66590dad8cbf76c161a01872d6bf2f956c47a04bdde983a7ec0627", 65442ULL },
    { L"SWRESAMPLE-2.DLL",    "e391db3e9efe7fde5b329fa27f3d1797ab4fd266c3911a5482b3425cd04deda4", 376832ULL },
    { L"untrunc.exe",         "2f915189c15380f7aa20d1fc40d82e1e7ea7f8df940972a0a001c6fed94314f2", 523264ULL }
};

static const ExpectedFile FFMPEG8_PAYLOAD = {
    L"ffmpeg-8.exe", "1fcb0cb525085cc5be3ad4be16799d60786b65cc36951622a018d00f78c0fb5d",
    98730496ULL
};

/* Small, self-contained SHA-256 implementation. */
typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    unsigned char block[64];
    size_t used;
} Sha256;

static const uint32_t SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static uint32_t rotr32(uint32_t v, unsigned n) { return (v >> n) | (v << (32U - n)); }

static void sha256_transform(Sha256 *s, const unsigned char block[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; ++i) {
        uint32_t x = w[i - 15], y = w[i - 2];
        uint32_t s0 = rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3);
        uint32_t s1 = rotr32(y, 17) ^ rotr32(y, 19) ^ (y >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a=s->state[0]; b=s->state[1]; c=s->state[2]; d=s->state[3];
    e=s->state[4]; f=s->state[5]; g=s->state[6]; h=s->state[7];
    for (i = 0; i < 64; ++i) {
        uint32_t s1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t s0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t1 = h + s1 + ch + SHA256_K[i] + w[i];
        t2 = s0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->state[0]+=a; s->state[1]+=b; s->state[2]+=c; s->state[3]+=d;
    s->state[4]+=e; s->state[5]+=f; s->state[6]+=g; s->state[7]+=h;
}

static void sha256_init(Sha256 *s) {
    static const uint32_t initial[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    memcpy(s->state, initial, sizeof(initial));
    s->bit_count = 0;
    s->used = 0;
}

static void sha256_update(Sha256 *s, const unsigned char *data, size_t len) {
    s->bit_count += (uint64_t)len * 8U;
    while (len) {
        size_t take = 64U - s->used;
        if (take > len) take = len;
        memcpy(s->block + s->used, data, take);
        s->used += take;
        data += take;
        len -= take;
        if (s->used == 64U) {
            sha256_transform(s, s->block);
            s->used = 0;
        }
    }
}

static void sha256_final(Sha256 *s, unsigned char digest[32]) {
    uint64_t bits = s->bit_count;
    int i;
    s->block[s->used++] = 0x80U;
    if (s->used > 56U) {
        while (s->used < 64U) s->block[s->used++] = 0;
        sha256_transform(s, s->block);
        s->used = 0;
    }
    while (s->used < 56U) s->block[s->used++] = 0;
    for (i = 7; i >= 0; --i) s->block[s->used++] = (unsigned char)(bits >> (i * 8));
    sha256_transform(s, s->block);
    for (i = 0; i < 8; ++i) {
        digest[i*4]   = (unsigned char)(s->state[i] >> 24);
        digest[i*4+1] = (unsigned char)(s->state[i] >> 16);
        digest[i*4+2] = (unsigned char)(s->state[i] >> 8);
        digest[i*4+3] = (unsigned char)s->state[i];
    }
}

static int sha256_file(const wchar_t *path, char hex[65]) {
    HANDLE file;
    DWORD attrs, got;
    unsigned char buffer[65536], digest[32];
    Sha256 sha;
    static const char digits[] = "0123456789abcdef";
    int i;
    attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    sha256_init(&sha);
    for (;;) {
        if (!ReadFile(file, buffer, sizeof(buffer), &got, NULL)) {
            CloseHandle(file);
            return 0;
        }
        if (!got) break;
        sha256_update(&sha, buffer, got);
    }
    CloseHandle(file);
    sha256_final(&sha, digest);
    for (i = 0; i < 32; ++i) {
        hex[i*2] = digits[digest[i] >> 4];
        hex[i*2+1] = digits[digest[i] & 15];
    }
    hex[64] = 0;
    return 1;
}


static int path_join(wchar_t *out, size_t cap, const wchar_t *dir, const wchar_t *name) {
    size_t a = wcslen(dir), b = wcslen(name);
    int slash = a && (dir[a-1] == L'\\' || dir[a-1] == L'/');
    if (a + (slash ? 0U : 1U) + b + 1U > cap) return 0;
    wcscpy(out, dir);
    if (!slash) wcscat(out, L"\\");
    wcscat(out, name);
    return 1;
}

static void trim_line(wchar_t *s) {
    wchar_t *start = s;
    size_t n;
    while (*start && iswspace(*start)) ++start;
    if (start != s) memmove(s, start, (wcslen(start) + 1) * sizeof(wchar_t));
    n = wcslen(s);
    while (n && iswspace(s[n-1])) s[--n] = 0;
    if (n >= 2 && ((s[0] == L'"' && s[n-1] == L'"') ||
                   (s[0] == L'\'' && s[n-1] == L'\''))) {
        memmove(s, s + 1, (n - 2) * sizeof(wchar_t));
        s[n-2] = 0;
    }
}

static int read_line(const wchar_t *prompt, wchar_t *out, size_t cap) {
    if (prompt) { fputws(prompt, stdout); fflush(stdout); }
    if (!fgetws(out, (int)cap, stdin)) return 0;
    trim_line(out);
    return 1;
}

static int ask_yes_no(const wchar_t *prompt, int default_yes) {
    wchar_t line[32];
    for (;;) {
        wprintf(L"%ls %ls ", prompt, default_yes ? L"[Y/n]" : L"[y/N]");
        fflush(stdout);
        if (!fgetws(line, (int)ARRAY_COUNT(line), stdin)) return 0;
        trim_line(line);
        if (!line[0]) return default_yes;
        if (towlower(line[0]) == L'y') return 1;
        if (towlower(line[0]) == L'n') return 0;
        wprintf(L"Please enter Y or N.\n");
    }
}

static void print_win_error(const wchar_t *what, DWORD error) {
    wchar_t *message = NULL;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                  FORMAT_MESSAGE_IGNORE_INSERTS;
    FormatMessageW(flags, NULL, error, 0, (wchar_t *)&message, 0, NULL);
    if (message) {
        size_t n = wcslen(message);
        while (n && iswspace(message[n-1])) message[--n] = 0;
        fwprintf(stderr, L"ERROR: %ls (Windows error %lu: %ls)\n", what, error, message);
        LocalFree(message);
    } else {
        fwprintf(stderr, L"ERROR: %ls (Windows error %lu)\n", what, error);
    }
}

static int normalize_path(const wchar_t *input, wchar_t out[PATH_CAP]) {
    DWORD n = GetFullPathNameW(input, PATH_CAP, out, NULL);
    return n > 0 && n < PATH_CAP;
}

static int path_is_file(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int path_is_directory(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static int same_directory_object(const wchar_t *left, const wchar_t *right) {
    BY_HANDLE_FILE_INFORMATION a, b;
    HANDLE left_handle, right_handle;
    int same=0;
    if (same_path(left,right)) return 1;
    left_handle=CreateFileW(left,FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                            NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if (left_handle==INVALID_HANDLE_VALUE) return 0;
    right_handle=CreateFileW(right,FILE_READ_ATTRIBUTES,
                             FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                             NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if (right_handle!=INVALID_HANDLE_VALUE) {
        if (GetFileInformationByHandle(left_handle,&a) &&
            GetFileInformationByHandle(right_handle,&b))
            same=(a.nFileIndexHigh || a.nFileIndexLow) &&
                 (b.nFileIndexHigh || b.nFileIndexLow) &&
                 a.dwVolumeSerialNumber==b.dwVolumeSerialNumber &&
                 a.nFileIndexHigh==b.nFileIndexHigh &&
                 a.nFileIndexLow==b.nFileIndexLow;
        CloseHandle(right_handle);
    }
    CloseHandle(left_handle);
    return same;
}


static int get_file_size(const wchar_t *path, U64 *size) {
    HANDLE h;
    DWORD low, high = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    SetLastError(NO_ERROR);
    low = GetFileSize(h, &high);
    if (low == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) { CloseHandle(h); return 0; }
    CloseHandle(h);
    *size = ((U64)high << 32) | (U64)low;
    return 1;
}

static int get_parent_directory(const wchar_t *path, wchar_t out[PATH_CAP]) {
    wchar_t *p;
    if (wcslen(path) + 1 > PATH_CAP) return 0;
    wcscpy(out, path);
    p = wcsrchr(out, L'\\');
    if (!p) p = wcsrchr(out, L'/');
    if (!p) return 0;
    if (p == out + 2 && out[1] == L':') p[1] = 0;
    else *p = 0;
    return 1;
}

static int get_stem(const wchar_t *path, wchar_t *out, size_t cap) {
    const wchar_t *name = wcsrchr(path, L'\\');
    const wchar_t *slash2 = wcsrchr(path, L'/');
    const wchar_t *dot;
    size_t n;
    if (!name || (slash2 && slash2 > name)) name = slash2;
    name = name ? name + 1 : path;
    dot = wcsrchr(name, L'.');
    n = dot && dot > name ? (size_t)(dot - name) : wcslen(name);
    if (!n || n + 1 > cap) return 0;
    wmemcpy(out, name, n);
    out[n] = 0;
    return 1;
}

static int has_extension(const wchar_t *path, const wchar_t *extension) {
    const wchar_t *dot = wcsrchr(path, L'.');
    const wchar_t *slash = wcsrchr(path, L'\\');
    if (!dot || (slash && dot < slash)) return 0;
    return _wcsicmp(dot, extension) == 0;
}

static int file_has_mp4_signature(const wchar_t *path) {
    const DWORD scan_capacity=1024U*1024U;
    unsigned char *buffer;
    HANDLE file;
    DWORD got=0;
    size_t offset=0;
    int found=0;
    file=CreateFileW(path,GENERIC_READ,
                     FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                     NULL,OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (file==INVALID_HANDLE_VALUE) return 0;
    buffer=(unsigned char *)malloc(scan_capacity);
    if (buffer && ReadFile(file,buffer,scan_capacity,&got,NULL)) {
        while (offset+8U<=got) {
            uint32_t size32=((uint32_t)buffer[offset]<<24) |
                            ((uint32_t)buffer[offset+1]<<16) |
                            ((uint32_t)buffer[offset+2]<<8) |
                            (uint32_t)buffer[offset+3];
            uint64_t box_size=size32;
            size_t header_size=8U;
            if (size32==1U) {
                int i;
                if (offset+16U>got) break;
                box_size=0;
                for (i=0;i<8;++i) box_size=(box_size<<8)|buffer[offset+8U+(size_t)i];
                header_size=16U;
            }
            if (!box_size || box_size<header_size || box_size>(uint64_t)(got-offset)) break;
            if (!memcmp(buffer+offset+4U,"ftyp",4U) && box_size>=header_size+8U) {
                found=1;
                break;
            }
            offset+=(size_t)box_size;
        }
    }
    free(buffer);
    CloseHandle(file);
    return found;
}


static int same_path(const wchar_t *a, const wchar_t *b) {
    return _wcsicmp(a, b) == 0;
}

static int append_char(wchar_t *out, size_t cap, size_t *at, wchar_t ch) {
    if (*at + 1 >= cap) return 0;
    out[(*at)++] = ch;
    out[*at] = 0;
    return 1;
}

static int append_quoted_argument(wchar_t *out, size_t cap, size_t *at, const wchar_t *arg) {
    const wchar_t *p = arg;
    size_t slashes, i;
    if (*at && !append_char(out, cap, at, L' ')) return 0;
    if (!append_char(out, cap, at, L'"')) return 0;
    for (;;) {
        slashes = 0;
        while (*p == L'\\') { ++slashes; ++p; }
        if (!*p) {
            for (i = 0; i < slashes * 2; ++i)
                if (!append_char(out, cap, at, L'\\')) return 0;
            break;
        }
        if (*p == L'"') {
            for (i = 0; i < slashes * 2 + 1; ++i)
                if (!append_char(out, cap, at, L'\\')) return 0;
            if (!append_char(out, cap, at, *p++)) return 0;
        } else {
            for (i = 0; i < slashes; ++i)
                if (!append_char(out, cap, at, L'\\')) return 0;
            if (!append_char(out, cap, at, *p++)) return 0;
        }
    }
    return append_char(out, cap, at, L'"');
}

static int build_command_line(const wchar_t *const argv[], int argc, wchar_t out[CMD_CAP]) {
    size_t at = 0;
    int i;
    out[0] = 0;
    if (!argv || argc <= 0) return 0;
    for (i = 0; i < argc; ++i) {
        if (!argv[i]) return 0;
        if (!append_quoted_argument(out, CMD_CAP, &at, argv[i])) return 0;
    }
    return 1;
}

static int run_process(const wchar_t *exe, const wchar_t *const argv[], int argc,
                       const wchar_t *working_dir, int show_command, DWORD *exit_code) {
    wchar_t command[CMD_CAP];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = (DWORD)-1;
    if (!build_command_line(argv, argc, command)) {
        fwprintf(stderr, L"ERROR: Invalid or too-long command line.\n");
        return 0;
    }
    if (show_command) wprintf(L"\nRunning:\n%ls\n\n", command);
    fflush(stdout);
    fflush(stderr);
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(exe, command, NULL, NULL, FALSE, 0, NULL, working_dir, &si, &pi)) {
        print_win_error(L"Could not start child process", GetLastError());
        return 0;
    }
    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(pi.hProcess, &code)) {
        DWORD error = GetLastError();
        CloseHandle(pi.hProcess);
        print_win_error(L"Could not wait for child process", error);
        return 0;
    }
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = code;
    return 1;
}

static int run_capture(const wchar_t *exe, const wchar_t *const argv[], int argc,
                       const wchar_t *working_dir, char *output, size_t cap, DWORD *exit_code) {
    wchar_t command[CMD_CAP];
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE read_pipe = NULL, write_pipe = NULL;
    DWORD got, code;
    size_t used = 0;
    int ok = 0, truncated=0;
    if (!output || !cap) return 0;
    output[0] = 0;
    if (!build_command_line(argv, argc, command)) return 0;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) return 0;
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;
    if (!CreateProcessW(exe, command, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL,
                        working_dir, &si, &pi)) {
        CloseHandle(read_pipe); CloseHandle(write_pipe);
        return 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(write_pipe);
    write_pipe = NULL;
    while (ReadFile(read_pipe, output + used, (DWORD)(cap - 1 - used), &got, NULL) && got) {
        used += got;
        if (used == cap - 1) {
            char discard[4096];
            truncated=1;
            while (ReadFile(read_pipe, discard, sizeof(discard), &got, NULL) && got) {}
            break;
        }
    }
    output[used] = 0;
    if (WaitForSingleObject(pi.hProcess, INFINITE) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(pi.hProcess, &code)) {
        if (exit_code) *exit_code = code;
        ok = 1;
    }
    CloseHandle(pi.hProcess);
    CloseHandle(read_pipe);
    if (truncated && cap>24) {
        static const char marker[]="\n[output truncated]\n";
        size_t marker_length=sizeof(marker)-1;
        memcpy(output+cap-1-marker_length,marker,marker_length);
        output[cap-1]=0;
    }
    return ok && !truncated;
}

static int verify_one(const wchar_t *path, const char *expected, int verbose) {
    char actual[65];
    const wchar_t *name = wcsrchr(path, L'\\');
    name = name ? name + 1 : path;
    if (!sha256_file(path, actual)) {
        if (verbose) wprintf(L"  [MISSING/UNREADABLE] %ls\n", name);
        return 0;
    }
    if (strcmp(actual, expected) != 0) {
        if (verbose) wprintf(L"  [HASH MISMATCH]     %ls\n", name);
        return 0;
    }
    if (verbose) wprintf(L"  [OK]                %ls\n", name);
    return 1;
}

static int verify_payload(const wchar_t *directory, const ExpectedFile *payload,
                          size_t payload_count, int verbose) {
    wchar_t path[PATH_CAP];
    size_t i;
    int all_ok = 1;
    for (i = 0; i < payload_count; ++i) {
        U64 size=0;
        if (!path_join(path,PATH_CAP,directory,payload[i].name) ||
            !get_file_size(path,&size) || size!=payload[i].size ||
            !verify_one(path,payload[i].sha256,verbose)) all_ok=0;
    }
    return all_ok;
}

static int verify_directory_manifest(const wchar_t *directory,
                                     const ExpectedFile *payload,
                                     size_t payload_count) {
    wchar_t pattern[PATH_CAP];
    WIN32_FIND_DATAW found;
    HANDLE search;
    int seen[16];
    size_t count=0, i;
    DWORD error;
    if (!payload_count || payload_count>ARRAY_COUNT(seen)) return 0;
    memset(seen,0,sizeof(seen));
    if (!path_join(pattern,PATH_CAP,directory,L"*")) return 0;
    search=FindFirstFileW(pattern,&found);
    if (search==INVALID_HANDLE_VALUE) return 0;
    do {
        int match=-1;
        if (!wcscmp(found.cFileName,L".") || !wcscmp(found.cFileName,L"..")) continue;
        for (i=0;i<payload_count;++i) {
            if (!_wcsicmp(found.cFileName,payload[i].name)) {
                match=(int)i;
                break;
            }
        }
        if (match<0 || seen[match] ||
            (found.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))) {
            fwprintf(stderr,L"ERROR: Unexpected or unsafe toolkit entry: %ls\n",found.cFileName);
            FindClose(search);
            return 0;
        }
        seen[match]=1;
        ++count;
    } while (FindNextFileW(search,&found));
    error=GetLastError();
    FindClose(search);
    if (error!=ERROR_NO_MORE_FILES || count!=payload_count) return 0;
    for (i=0;i<payload_count;++i) if (!seen[i]) return 0;
    return 1;
}

static int verify_tool_root_manifest(const wchar_t *tool_root) {
    static const wchar_t *expected_names[]={
        L"ffmpeg-8.exe",L"ffmpeg-9",L"untrunc-a87f33a"
    };
    wchar_t pattern[PATH_CAP];
    WIN32_FIND_DATAW found;
    HANDLE search;
    int seen[ARRAY_COUNT(expected_names)]={0,0,0};
    size_t count=0, i;
    DWORD error;
    if (!path_join(pattern,PATH_CAP,tool_root,L"*")) return 0;
    search=FindFirstFileW(pattern,&found);
    if (search==INVALID_HANDLE_VALUE) return 0;
    do {
        int match=-1, should_be_directory;
        if (!wcscmp(found.cFileName,L".") || !wcscmp(found.cFileName,L"..")) continue;
        for (i=0;i<ARRAY_COUNT(expected_names);++i)
            if (!_wcsicmp(found.cFileName,expected_names[i])) { match=(int)i; break; }
        should_be_directory=match>0;
        if (match<0 || seen[match] ||
            (found.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
            (!!(found.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=should_be_directory)) {
            fwprintf(stderr,L"ERROR: Unexpected or unsafe toolkit entry: %ls\n",found.cFileName);
            FindClose(search);
            return 0;
        }
        seen[match]=1;
        ++count;
    } while (FindNextFileW(search,&found));
    error=GetLastError();
    FindClose(search);
    if (error!=ERROR_NO_MORE_FILES || count!=ARRAY_COUNT(expected_names)) return 0;
    for (i=0;i<ARRAY_COUNT(expected_names);++i) if (!seen[i]) return 0;
    return 1;
}

static int toolkit_payload_sizes_ready(const wchar_t *tool_root) {
    wchar_t ffmpeg9[PATH_CAP], untrunc[PATH_CAP], path[PATH_CAP];
    size_t i;
    U64 size;
    if (!path_join(ffmpeg9,PATH_CAP,tool_root,L"ffmpeg-9") ||
        !path_join(untrunc,PATH_CAP,tool_root,L"untrunc-a87f33a") ||
        !path_join(path,PATH_CAP,tool_root,FFMPEG8_PAYLOAD.name) ||
        !get_file_size(path,&size) || size!=FFMPEG8_PAYLOAD.size) return 0;
    for (i=0;i<ARRAY_COUNT(FFMPEG9_PAYLOAD);++i)
        if (!path_join(path,PATH_CAP,ffmpeg9,FFMPEG9_PAYLOAD[i].name) ||
            !get_file_size(path,&size) || size!=FFMPEG9_PAYLOAD[i].size) return 0;
    for (i=0;i<ARRAY_COUNT(UNTRUNC_PAYLOAD);++i)
        if (!path_join(path,PATH_CAP,untrunc,UNTRUNC_PAYLOAD[i].name) ||
            !get_file_size(path,&size) || size!=UNTRUNC_PAYLOAD[i].size) return 0;
    return 1;
}

static int wait_for_toolkit_payload(const wchar_t *tool_root) {
    int attempts;
    for (attempts=0;attempts<1200;++attempts) {
        if (toolkit_payload_sizes_ready(tool_root)) {
            Sleep(200);
            return toolkit_payload_sizes_ready(tool_root);
        }
        Sleep(100);
    }
    return 0;
}

static int verify_complete_toolkit(const wchar_t *tool_root, int verbose) {
    wchar_t ffmpeg9[PATH_CAP], untrunc[PATH_CAP];
    if (!verify_tool_root_manifest(tool_root) ||
        !path_join(ffmpeg9,PATH_CAP,tool_root,L"ffmpeg-9") ||
        !path_join(untrunc,PATH_CAP,tool_root,L"untrunc-a87f33a") ||
        !verify_directory_manifest(ffmpeg9,FFMPEG9_PAYLOAD,ARRAY_COUNT(FFMPEG9_PAYLOAD)) ||
        !verify_directory_manifest(untrunc,UNTRUNC_PAYLOAD,ARRAY_COUNT(UNTRUNC_PAYLOAD)) ||
        !verify_payload(ffmpeg9,FFMPEG9_PAYLOAD,ARRAY_COUNT(FFMPEG9_PAYLOAD),verbose) ||
        !verify_payload(untrunc,UNTRUNC_PAYLOAD,ARRAY_COUNT(UNTRUNC_PAYLOAD),verbose) ||
        !verify_payload(tool_root,&FFMPEG8_PAYLOAD,1,verbose)) return 0;
    return 1;
}

static int get_free_bytes(const wchar_t *directory, U64 *free_bytes) {
    ULARGE_INTEGER available;
    if (!GetDiskFreeSpaceExW(directory, &available, NULL, NULL)) return 0;
    *free_bytes = (U64)available.QuadPart;
    return 1;
}

static U64 to_mib(U64 bytes) { return (bytes + 1048575ULL) / 1048576ULL; }

static uint32_t read_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) |
           ((uint32_t)p[3]<<24);
}

static U64 read_le64(const unsigned char *p) {
    return (U64)read_le32(p) | ((U64)read_le32(p+4)<<32);
}

static void write_le32(unsigned char *p, uint32_t value) {
    p[0]=(unsigned char)value; p[1]=(unsigned char)(value>>8);
    p[2]=(unsigned char)(value>>16); p[3]=(unsigned char)(value>>24);
}

static void write_le64(unsigned char *p, U64 value) {
    write_le32(p,(uint32_t)value);
    write_le32(p+4,(uint32_t)(value>>32));
}

static int read_exact(HANDLE file, void *buffer, DWORD bytes) {
    unsigned char *out=(unsigned char *)buffer;
    DWORD total=0;
    while (total<bytes) {
        DWORD got=0;
        if (!ReadFile(file,out+total,bytes-total,&got,NULL) || !got) return 0;
        total+=got;
    }
    return 1;
}

static int write_exact(HANDLE file, const void *buffer, DWORD bytes) {
    const unsigned char *in=(const unsigned char *)buffer;
    DWORD total=0;
    while (total<bytes) {
        DWORD put=0;
        if (!WriteFile(file,in+total,bytes-total,&put,NULL) || !put) return 0;
        total+=put;
    }
    return 1;
}

static int get_handle_size(HANDLE file, U64 *size) {
    DWORD high=0, low;
    SetLastError(NO_ERROR);
    low=GetFileSize(file,&high);
    if (low==INVALID_FILE_SIZE && GetLastError()!=NO_ERROR) return 0;
    *size=((U64)high<<32)|(U64)low;
    return 1;
}

static int validate_license_archive(const wchar_t *path) {
    U64 size;
    char digest[65];
    return get_file_size(path,&size) && size==EMBEDDED_LICENSE_BYTES &&
           sha256_file(path,digest) &&
           !strcmp(digest,"217ffd35c581c5c8889dc642e1a67603f6b830b17a7f331df1a8c2bf2b914dba");
}

static int sha256_handle_range(HANDLE file, U64 start, U64 length, char hex[65]) {
    unsigned char buffer[65536], digest[32];
    static const char digits[]="0123456789abcdef";
    LARGE_INTEGER offset;
    Sha256 sha;
    U64 remaining=length;
    int i;
    offset.QuadPart=(LONGLONG)start;
    if (!SetFilePointerEx(file,offset,NULL,FILE_BEGIN)) return 0;
    sha256_init(&sha);
    while (remaining) {
        DWORD want=remaining>sizeof(buffer)?(DWORD)sizeof(buffer):(DWORD)remaining;
        DWORD got=0;
        if (!ReadFile(file,buffer,want,&got,NULL) || got!=want) return 0;
        sha256_update(&sha,buffer,got);
        remaining-=got;
    }
    sha256_final(&sha,digest);
    for (i=0;i<32;++i) {
        hex[i*2]=digits[digest[i]>>4];
        hex[i*2+1]=digits[digest[i]&15];
    }
    hex[64]=0;
    return 1;
}

static int validate_embedded_license(HANDLE source, U64 total, U64 *start) {
    unsigned char trailer[BUNDLE_TRAILER_BYTES];
    char digest[65];
    LARGE_INTEGER offset;
    U64 license_start;
    if (total<=(U64)(EMBEDDED_LICENSE_BYTES+EMBEDDED_KIT_BYTES+BUNDLE_TRAILER_BYTES))
        return 0;
    offset.QuadPart=(LONGLONG)(total-BUNDLE_TRAILER_BYTES);
    if (!SetFilePointerEx(source,offset,NULL,FILE_BEGIN) ||
        !read_exact(source,trailer,BUNDLE_TRAILER_BYTES)) return 0;
    if (memcmp(trailer,"RSVTOMP4KIT0001",15) || trailer[15]!=0 ||
        read_le32(trailer+16)!=1U || read_le32(trailer+20)!=BUNDLE_TRAILER_BYTES ||
        read_le64(trailer+24)!=EMBEDDED_KIT_BYTES) return 0;
    license_start=total-BUNDLE_TRAILER_BYTES-EMBEDDED_KIT_BYTES-EMBEDDED_LICENSE_BYTES;
    if (!license_start || !sha256_handle_range(source,license_start,EMBEDDED_LICENSE_BYTES,digest) ||
        strcmp(digest,"217ffd35c581c5c8889dc642e1a67603f6b830b17a7f331df1a8c2bf2b914dba"))
        return 0;
    *start=license_start;
    return 1;
}

static int extract_bundled_license_zip(wchar_t archive[PATH_CAP]) {
    unsigned char buffer[65536];
    wchar_t self[PATH_CAP], temp_directory[PATH_CAP], cache_directory[PATH_CAP];
    wchar_t writing[PATH_CAP];
    HANDLE source=INVALID_HANDLE_VALUE, output=INVALID_HANDLE_VALUE, cache_mutex=NULL;
    LARGE_INTEGER offset;
    U64 total, remaining, license_start=0;
    DWORD n, wait_result;
    int ok=0, mutex_owned=0;
    archive[0]=0;
    writing[0]=0;
    n=GetModuleFileNameW(NULL,self,PATH_CAP);
    if (!n || n>=PATH_CAP) {
        fwprintf(stderr,L"ERROR: Cannot locate the executable containing license.zip.\n");
        return 0;
    }
    source=CreateFileW(self,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,NULL,
                       OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (source==INVALID_HANDLE_VALUE || !get_handle_size(source,&total) ||
        !validate_embedded_license(source,total,&license_start)) {
        fwprintf(stderr,L"ERROR: The current RSVtoMP4.exe does not contain the expected valid license.zip.\n");
        goto done;
    }
    cache_mutex=CreateMutexW(NULL,FALSE,L"Local\\RSVtoMP4-License-217ffd35c581c5c8");
    if (!cache_mutex) {
        print_win_error(L"Could not create the license archive cache lock",GetLastError());
        goto done;
    }
    wait_result=WaitForSingleObject(cache_mutex,15000);
    if (wait_result==WAIT_OBJECT_0 || wait_result==WAIT_ABANDONED) mutex_owned=1;
    else {
        if (wait_result==WAIT_TIMEOUT)
            fwprintf(stderr,L"ERROR: Another RSVtoMP4 process is still preparing license.zip.\n");
        else print_win_error(L"Could not acquire the license archive cache lock",GetLastError());
        goto done;
    }
    n=GetTempPathW(PATH_CAP,temp_directory);
    if (!n || n>=PATH_CAP ||
        !path_join(cache_directory,PATH_CAP,temp_directory,
                   L"RSVtoMP4License-217ffd35c581c5c8")) {
        fwprintf(stderr,L"ERROR: Cannot choose a temporary path for license.zip.\n");
        goto done;
    }
    {
        DWORD attrs=GetFileAttributesW(cache_directory);
        if (attrs==INVALID_FILE_ATTRIBUTES) {
            if (!CreateDirectoryW(cache_directory,NULL)) {
                print_win_error(L"Could not create the license archive cache directory",GetLastError());
                goto done;
            }
        } else if (!(attrs&FILE_ATTRIBUTE_DIRECTORY) || (attrs&FILE_ATTRIBUTE_REPARSE_POINT)) {
            fwprintf(stderr,L"ERROR: The license archive cache path is not a safe directory.\n");
            goto done;
        }
    }
    if (!path_join(archive,PATH_CAP,cache_directory,L"license.zip") ||
        !path_join(writing,PATH_CAP,cache_directory,L"license.zip.writing")) goto done;
    /* The embedded copy in this exact executable has already been verified above.
       A cached copy is reusable only after that check and only if its own hash matches. */
    if (validate_license_archive(archive)) { ok=1; goto done; }
    if (GetFileAttributesW(archive)!=INVALID_FILE_ATTRIBUTES && !DeleteFileW(archive)) {
        print_win_error(L"Could not replace an invalid cached license.zip",GetLastError());
        goto done;
    }
    if (GetFileAttributesW(writing)!=INVALID_FILE_ATTRIBUTES && !DeleteFileW(writing)) {
        print_win_error(L"Could not remove a stale license.zip writing file",GetLastError());
        goto done;
    }
    offset.QuadPart=(LONGLONG)license_start;
    if (!SetFilePointerEx(source,offset,NULL,FILE_BEGIN)) goto done;
    output=CreateFileW(writing,GENERIC_WRITE,0,NULL,CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (output==INVALID_HANDLE_VALUE) {
        print_win_error(L"Could not create the extracted license.zip writing file",GetLastError());
        goto done;
    }
    remaining=EMBEDDED_LICENSE_BYTES;
    while (remaining) {
        DWORD part=remaining>sizeof(buffer)?(DWORD)sizeof(buffer):(DWORD)remaining;
        if (!read_exact(source,buffer,part) || !write_exact(output,buffer,part)) goto done;
        remaining-=part;
    }
    if (!FlushFileBuffers(output)) goto done;
    CloseHandle(output); output=INVALID_HANDLE_VALUE;
    if (!validate_license_archive(writing)) {
        fwprintf(stderr,L"ERROR: The extracted license.zip failed SHA-256 validation.\n");
        goto done;
    }
    if (!MoveFileExW(writing,archive,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)) {
        print_win_error(L"Could not commit the extracted license.zip",GetLastError());
        goto done;
    }
    writing[0]=0;
    if (!validate_license_archive(archive)) {
        fwprintf(stderr,L"ERROR: The committed license.zip failed SHA-256 validation.\n");
        DeleteFileW(archive);
        goto done;
    }
    ok=1;
done:
    if (output!=INVALID_HANDLE_VALUE) CloseHandle(output);
    if (source!=INVALID_HANDLE_VALUE) CloseHandle(source);
    if (!ok && writing[0]) DeleteFileW(writing);
    if (mutex_owned) ReleaseMutex(cache_mutex);
    if (cache_mutex) CloseHandle(cache_mutex);
    return ok;
}

static int open_bundled_license_zip(void) {
    wchar_t archive[PATH_CAP], windows_directory[PATH_CAP], explorer[PATH_CAP], command[CMD_CAP];
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    DWORD length;
    int written;
    if (!extract_bundled_license_zip(archive)) return 0;
    length=GetWindowsDirectoryW(windows_directory,PATH_CAP);
    if (!length || length>=PATH_CAP ||
        !path_join(explorer,PATH_CAP,windows_directory,L"explorer.exe") ||
        !path_is_file(explorer)) {
        fwprintf(stderr,L"ERROR: Could not locate Windows Explorer.\n");
        return 0;
    }
    written=_snwprintf(command,ARRAY_COUNT(command),L"\"%ls\" \"%ls\"",explorer,archive);
    if (written<0 || (size_t)written>=ARRAY_COUNT(command)) return 0;
    memset(&startup,0,sizeof(startup));
    memset(&process,0,sizeof(process));
    startup.cb=sizeof(startup);
    if (!CreateProcessW(explorer,command,NULL,NULL,FALSE,0,NULL,NULL,&startup,&process)) {
        print_win_error(L"Could not open license.zip with Explorer",GetLastError());
        return 0;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    wprintf(L"Opened license.zip in Explorer:\n  %ls\n",archive);
    return 1;
}

static int extract_embedded_kit(const wchar_t *session_root, wchar_t kit[PATH_CAP]) {
    static const unsigned char expected_digest[32]={
        0xbb,0x6e,0x7d,0xc5,0x47,0x94,0xe2,0xaa,0xdd,0xad,0x35,0x85,0x43,0x54,0xe6,0xf3,
        0x5d,0xe3,0x19,0x58,0x0f,0xd1,0x8c,0xb0,0x92,0x06,0x0f,0x2c,0x81,0xc6,0xa3,0x64
    };
    unsigned char trailer[BUNDLE_TRAILER_BYTES], buffer[65536];
    wchar_t self[PATH_CAP];
    HANDLE source=INVALID_HANDLE_VALUE, output=INVALID_HANDLE_VALUE;
    LARGE_INTEGER offset;
    U64 total, remaining, extracted_size;
    DWORD n;
    int ok=0;
    n=GetModuleFileNameW(NULL,self,PATH_CAP);
    if (!n || n>=PATH_CAP || !path_join(kit,PATH_CAP,session_root,L"rsv-kit.exe")) {
        fwprintf(stderr,L"ERROR: Cannot locate the embedded toolkit payload.\n");
        return 0;
    }
    source=CreateFileW(self,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,NULL,
                       OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (source==INVALID_HANDLE_VALUE || !get_handle_size(source,&total) ||
        total<=(U64)(EMBEDDED_LICENSE_BYTES+EMBEDDED_KIT_BYTES+BUNDLE_TRAILER_BYTES)) {
        fwprintf(stderr,L"ERROR: RSVtoMP4.exe does not contain the expected bundled rsv-kit payload.\n");
        goto done;
    }
    offset.QuadPart=(LONGLONG)(total-BUNDLE_TRAILER_BYTES);
    if (!SetFilePointerEx(source,offset,NULL,FILE_BEGIN) ||
        !read_exact(source,trailer,BUNDLE_TRAILER_BYTES)) {
        fwprintf(stderr,L"ERROR: Could not read the bundled-tool trailer.\n");
        goto done;
    }
    if (memcmp(trailer,"RSVTOMP4KIT0001",15) || trailer[15]!=0 ||
        read_le32(trailer+16)!=1U || read_le32(trailer+20)!=BUNDLE_TRAILER_BYTES ||
        read_le64(trailer+24)!=EMBEDDED_KIT_BYTES ||
        memcmp(trailer+32,expected_digest,sizeof(expected_digest))) {
        fwprintf(stderr,L"ERROR: The bundled-tool trailer is absent, damaged, or untrusted.\n");
        goto done;
    }
    offset.QuadPart=(LONGLONG)(total-BUNDLE_TRAILER_BYTES-EMBEDDED_KIT_BYTES);
    if (offset.QuadPart<=0 || !SetFilePointerEx(source,offset,NULL,FILE_BEGIN)) goto done;
    output=CreateFileW(kit,GENERIC_WRITE,0,NULL,CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (output==INVALID_HANDLE_VALUE) {
        print_win_error(L"Could not create the private rsv-kit payload",GetLastError());
        goto done;
    }
    remaining=EMBEDDED_KIT_BYTES;
    while (remaining) {
        DWORD part=remaining>sizeof(buffer)?(DWORD)sizeof(buffer):(DWORD)remaining;
        if (!read_exact(source,buffer,part) || !write_exact(output,buffer,part)) goto done;
        remaining-=part;
    }
    if (!FlushFileBuffers(output)) goto done;
    CloseHandle(output); output=INVALID_HANDLE_VALUE;
    if (!get_file_size(kit,&extracted_size) || extracted_size!=EMBEDDED_KIT_BYTES ||
        !verify_one(kit,KIT_SHA256,1)) {
        fwprintf(stderr,L"ERROR: The embedded rsv-kit payload failed SHA-256 validation.\n");
        goto done;
    }
    ok=1;
done:
    if (output!=INVALID_HANDLE_VALUE) CloseHandle(output);
    if (source!=INVALID_HANDLE_VALUE) CloseHandle(source);
    if (!ok) DeleteFileW(kit);
    return ok;
}

typedef LONG (WINAPI *BCryptGenRandomPointer)(void *, unsigned char *, ULONG, ULONG);

static void close_private_session_lock(void) {
    if (private_session_lock!=INVALID_HANDLE_VALUE) {
        CloseHandle(private_session_lock);
        private_session_lock=INVALID_HANDLE_VALUE;
    }
}

static int create_private_session_lock(const wchar_t *session_root) {
    static const unsigned char magic[16]="RSVTOMP4SESSION";
    unsigned char record[32];
    wchar_t lock_path[PATH_CAP];
    DWORD error;
    if (!path_join(lock_path,PATH_CAP,session_root,L"active.lock")) return 0;
    memset(record,0,sizeof(record));
    memcpy(record,magic,sizeof(magic));
    write_le32(record+16,1U);
    write_le32(record+20,(uint32_t)sizeof(record));
    private_session_lock=CreateFileW(lock_path,GENERIC_READ|GENERIC_WRITE,0,NULL,CREATE_NEW,
                                    FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_TEMPORARY|
                                    FILE_FLAG_WRITE_THROUGH,NULL);
    if (private_session_lock==INVALID_HANDLE_VALUE) {
        print_win_error(L"Could not create the private-session lock",GetLastError());
        return 0;
    }
    if (!write_exact(private_session_lock,record,sizeof(record)) ||
        !FlushFileBuffers(private_session_lock)) {
        error=GetLastError();
        close_private_session_lock();
        DeleteFileW(lock_path);
        print_win_error(L"Could not initialize the private-session lock",error);
        return 0;
    }
    return 1;
}

static int restore_abandoned_session_lock(const wchar_t *session_root) {
    static const unsigned char magic[16]="RSVTOMP4SESSION";
    unsigned char record[32];
    wchar_t lock_path[PATH_CAP];
    HANDLE lock;
    DWORD attrs=GetFileAttributesW(session_root);
    int ok;
    if (attrs==INVALID_FILE_ATTRIBUTES || !(attrs&FILE_ATTRIBUTE_DIRECTORY) ||
        (attrs&FILE_ATTRIBUTE_REPARSE_POINT) ||
        !path_join(lock_path,PATH_CAP,session_root,L"active.lock")) return 0;
    memset(record,0,sizeof(record));
    memcpy(record,magic,sizeof(magic));
    write_le32(record+16,1U);
    write_le32(record+20,(uint32_t)sizeof(record));
    lock=CreateFileW(lock_path,GENERIC_READ|GENERIC_WRITE,0,NULL,CREATE_ALWAYS,
                     FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_TEMPORARY|
                     FILE_FLAG_WRITE_THROUGH,NULL);
    if (lock==INVALID_HANDLE_VALUE) return 0;
    ok=write_exact(lock,record,sizeof(record)) && FlushFileBuffers(lock);
    CloseHandle(lock);
    return ok;
}

static int create_private_tool_session(wchar_t session_root[PATH_CAP],
                                       wchar_t tool_dir[PATH_CAP]) {
    wchar_t temp[PATH_CAP], name[128];
    unsigned char random_bytes[16];
    HMODULE bcrypt;
    BCryptGenRandomPointer random_function=NULL;
    LARGE_INTEGER counter;
    U64 free_bytes;
    DWORD length, attempt;
    int random_ok=0;
    session_root[0]=0; tool_dir[0]=0;
    length=GetTempPathW(PATH_CAP,temp);
    if (!length || length>=PATH_CAP) {
        print_win_error(L"Could not find the Windows temporary directory",GetLastError());
        return 0;
    }
    cleanup_abandoned_tool_sessions(temp);
    if (get_free_bytes(temp,&free_bytes) && free_bytes<TOOL_SESSION_BYTES) {
        wprintf(L"WARNING: The temporary volume has %I64u MiB free; the private bundled toolkit\n"
                L"may need about %I64u MiB while RSVtoMP4 is running.\n",
                to_mib(free_bytes),to_mib(TOOL_SESSION_BYTES));
        if (!ask_yes_no(L"Try preparing the bundled toolkit anyway?",0)) return 0;
    }
    memset(random_bytes,0,sizeof(random_bytes));
    bcrypt=LoadLibraryW(L"bcrypt.dll");
    if (bcrypt) {
        random_function=(BCryptGenRandomPointer)GetProcAddress(bcrypt,"BCryptGenRandom");
        if (random_function && random_function(NULL,random_bytes,sizeof(random_bytes),2)>=0)
            random_ok=1;
        FreeLibrary(bcrypt);
    }
    if (!random_ok) {
        QueryPerformanceCounter(&counter);
        write_le64(random_bytes,(U64)counter.QuadPart);
        write_le32(random_bytes+8,GetCurrentProcessId());
        write_le32(random_bytes+12,GetTickCount());
    }
    for (attempt=0;attempt<64;++attempt) {
        int written=_snwprintf(name,ARRAY_COUNT(name),
            L"RSVtoMP4-%08lx-%08lx-%08lx-%08lx-%02lu",
            (unsigned long)read_le32(random_bytes),
            (unsigned long)read_le32(random_bytes+4),
            (unsigned long)read_le32(random_bytes+8),
            (unsigned long)read_le32(random_bytes+12),(unsigned long)attempt);
        if (written<0 || (size_t)written>=ARRAY_COUNT(name) ||
            !path_join(session_root,PATH_CAP,temp,name)) return 0;
        if (CreateDirectoryW(session_root,NULL)) break;
        if (GetLastError()!=ERROR_ALREADY_EXISTS) {
            print_win_error(L"Could not create the private toolkit directory",GetLastError());
            session_root[0]=0;
            return 0;
        }
    }
    if (attempt==64) {
        fwprintf(stderr,L"ERROR: Could not allocate a unique private toolkit directory.\n");
        session_root[0]=0;
        return 0;
    }
    if (!create_private_session_lock(session_root)) {
        cleanup_private_tree(session_root);
        session_root[0]=0;
        return 0;
    }
    if (!path_join(tool_dir,PATH_CAP,session_root,L"tools") ||
        !CreateDirectoryW(tool_dir,NULL)) {
        print_win_error(L"Could not create the private extracted-tool directory",GetLastError());
        close_private_session_lock();
        cleanup_private_tree(session_root);
        session_root[0]=0; tool_dir[0]=0;
        return 0;
    }
    return 1;
}

static int cleanup_private_node(const wchar_t *path, unsigned depth) {
    wchar_t pattern[PATH_CAP], child[PATH_CAP];
    WIN32_FIND_DATAW found;
    HANDLE search;
    DWORD error;
    int ok=1;
    if (depth>32 || !path_join(pattern,PATH_CAP,path,L"*")) return 0;
    search=FindFirstFileW(pattern,&found);
    if (search!=INVALID_HANDLE_VALUE) {
        do {
            DWORD attrs, cleaned_attrs;
            if (!wcscmp(found.cFileName,L".") || !wcscmp(found.cFileName,L"..")) continue;
            if (depth==0 && !_wcsicmp(found.cFileName,L"active.lock")) continue;
            if (!path_join(child,PATH_CAP,path,found.cFileName)) { ok=0; continue; }
            attrs=GetFileAttributesW(child);
            if (attrs==INVALID_FILE_ATTRIBUTES) continue;
            cleaned_attrs=attrs&~(FILE_ATTRIBUTE_READONLY|FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM);
            if (!cleaned_attrs) cleaned_attrs=FILE_ATTRIBUTE_NORMAL;
            SetFileAttributesW(child,cleaned_attrs);
            if (attrs&FILE_ATTRIBUTE_REPARSE_POINT) {
                if (attrs&FILE_ATTRIBUTE_DIRECTORY) {
                    if (!RemoveDirectoryW(child) && GetLastError()!=ERROR_FILE_NOT_FOUND) ok=0;
                } else if (!DeleteFileW(child) && GetLastError()!=ERROR_FILE_NOT_FOUND) ok=0;
            } else if (attrs&FILE_ATTRIBUTE_DIRECTORY) {
                if (!cleanup_private_node(child,depth+1)) ok=0;
            } else if (!DeleteFileW(child) && GetLastError()!=ERROR_FILE_NOT_FOUND) ok=0;
        } while (FindNextFileW(search,&found));
        error=GetLastError();
        FindClose(search);
        if (error!=ERROR_NO_MORE_FILES) ok=0;
    } else if (GetLastError()!=ERROR_FILE_NOT_FOUND) ok=0;
    if (!ok) return 0;
    if (depth==0 && path_join(child,PATH_CAP,path,L"active.lock")) {
        DWORD attrs=GetFileAttributesW(child);
        if (attrs!=INVALID_FILE_ATTRIBUTES) {
            DWORD cleaned_attrs=attrs&~(FILE_ATTRIBUTE_READONLY|FILE_ATTRIBUTE_HIDDEN|
                                        FILE_ATTRIBUTE_SYSTEM);
            if (!cleaned_attrs) cleaned_attrs=FILE_ATTRIBUTE_NORMAL;
            SetFileAttributesW(child,cleaned_attrs);
            if (attrs&FILE_ATTRIBUTE_DIRECTORY) ok=RemoveDirectoryW(child)!=0;
            else ok=DeleteFileW(child)!=0;
            if (!ok && GetLastError()!=ERROR_FILE_NOT_FOUND &&
                GetLastError()!=ERROR_PATH_NOT_FOUND) return 0;
        }
    }
    SetFileAttributesW(path,FILE_ATTRIBUTE_NORMAL);
    if (!RemoveDirectoryW(path)) {
        error=GetLastError();
        if (error==ERROR_PATH_NOT_FOUND || error==ERROR_FILE_NOT_FOUND) return 1;
        if (depth==0) restore_abandoned_session_lock(path);
        return 0;
    }
    return 1;
}

static int cleanup_private_tree(const wchar_t *session_root) {
    unsigned attempt;
    if (!session_root || !session_root[0]) return 1;
    /* Windows security scanners can briefly retain a just-executed FFmpeg image.
       Give that transient handle time to close so a successful run does not leave
       the private encoder payload behind. */
    for (attempt=0;attempt<100;++attempt) {
        DWORD attrs=GetFileAttributesW(session_root);
        if (attrs==INVALID_FILE_ATTRIBUTES) {
            DWORD error=GetLastError();
            if (error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND) return 1;
            Sleep(100);
            continue;
        }
        if (attrs&FILE_ATTRIBUTE_REPARSE_POINT)
            return !(attrs&FILE_ATTRIBUTE_DIRECTORY)?DeleteFileW(session_root):RemoveDirectoryW(session_root);
        if (cleanup_private_node(session_root,0) &&
            GetFileAttributesW(session_root)==INVALID_FILE_ATTRIBUTES) {
            DWORD error=GetLastError();
            if (error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND) return 1;
        }
        Sleep(100);
    }
    if (GetFileAttributesW(session_root)==INVALID_FILE_ATTRIBUTES) {
        DWORD error=GetLastError();
        return error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND;
    }
    return 0;
}

static int abandoned_session_is_safe_to_remove(const wchar_t *session_root) {
    static const unsigned char magic[16]="RSVTOMP4SESSION";
    unsigned char record[32];
    wchar_t lock_path[PATH_CAP];
    HANDLE lock;
    U64 size;
    int valid;
    if (!path_join(lock_path,PATH_CAP,session_root,L"active.lock")) return 0;
    lock=CreateFileW(lock_path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if (lock==INVALID_HANDLE_VALUE) return 0;
    valid=get_handle_size(lock,&size) && size==sizeof(record) &&
          read_exact(lock,record,sizeof(record)) &&
          !memcmp(record,magic,sizeof(magic)) && read_le32(record+16)==1U &&
          read_le32(record+20)==sizeof(record);
    CloseHandle(lock);
    return valid;
}

static void cleanup_abandoned_tool_sessions(const wchar_t *temp_directory) {
    wchar_t pattern[PATH_CAP], candidate[PATH_CAP];
    WIN32_FIND_DATAW found;
    HANDLE search;
    if (!path_join(pattern,PATH_CAP,temp_directory,L"RSVtoMP4-*")) return;
    search=FindFirstFileW(pattern,&found);
    if (search==INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(found.cFileName,L".") || !wcscmp(found.cFileName,L"..") ||
            !(found.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) ||
            (found.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
            !path_join(candidate,PATH_CAP,temp_directory,found.cFileName)) continue;
        if (abandoned_session_is_safe_to_remove(candidate) && cleanup_private_tree(candidate))
            wprintf(L"Removed an abandoned private toolkit session from an earlier crash.\n");
    } while (FindNextFileW(search,&found));
    FindClose(search);
}

static int ensure_toolkit(const wchar_t *tool_dir) {
    wchar_t kit[PATH_CAP], session_root[PATH_CAP], output_arg[PATH_CAP + 4];
    const wchar_t *args[3];
    DWORD code = (DWORD)-1;
    if (!get_parent_directory(tool_dir,session_root)) return 0;
    wprintf(L"Extracting and validating the embedded rsv-kit.exe...\n");
    if (!extract_embedded_kit(session_root,kit)) return 0;
    wprintf(L"Extracting its tools into the private session directory...\n");
    if (wcslen(tool_dir) + 3 >= ARRAY_COUNT(output_arg)) return 0;
    wcscpy(output_arg, L"-o");
    wcscat(output_arg, tool_dir);
    args[0] = kit; args[1] = L"-y"; args[2] = output_arg;
    if (!run_process(kit,args,3,session_root,1,&code) || code!=0) {
        fwprintf(stderr, L"ERROR: rsv-kit.exe extraction failed (exit code %lu).\n", code);
        return 0;
    }
    wprintf(L"Waiting for the three-part toolkit extraction to finish...\n");
    if (!wait_for_toolkit_payload(tool_dir)) {
        fwprintf(stderr,L"ERROR: Toolkit extraction did not finish with every expected file.\n");
        return 0;
    }
    wprintf(L"Validating the exact 18-file toolkit manifest and every SHA-256...\n");
    if (!verify_complete_toolkit(tool_dir,1)) {
        fwprintf(stderr,L"ERROR: Extracted toolkit validation failed. Nothing will be run.\n");
        return 0;
    }
    wprintf(L"Toolkit extraction and validation complete.\n");
    return 1;
}

static int prompt_existing_file(const wchar_t *prompt, const wchar_t *expected_ext,
                                wchar_t out[PATH_CAP]) {
    wchar_t line[LINE_CAP];
    for (;;) {
        if (!read_line(prompt, line, ARRAY_COUNT(line))) return 0;
        if (!line[0]) { wprintf(L"A file path is required.\n"); continue; }
        if (!normalize_path(line, out)) { wprintf(L"That path is invalid or too long.\n"); continue; }
        if (!path_is_file(out)) { wprintf(L"File not found: %ls\n", out); continue; }
        if (expected_ext && !has_extension(out, expected_ext)) {
            wprintf(L"That file must have the %ls extension.\n", expected_ext);
            continue;
        }
        return 1;
    }
}

static int prompt_existing_file_or_directory(const wchar_t *prompt,
                                             wchar_t out[PATH_CAP]) {
    wchar_t line[LINE_CAP];
    for (;;) {
        if (!read_line(prompt,line,ARRAY_COUNT(line))) return 0;
        if (!line[0]) { wprintf(L"A file or folder path is required.\n"); continue; }
        if (!normalize_path(line,out)) { wprintf(L"That path is invalid or too long.\n"); continue; }
        if (!path_is_file(out) && !path_is_directory(out)) {
            wprintf(L"File or folder not found: %ls\n",out);
            continue;
        }
        return 1;
    }
}

static int prompt_directory(const wchar_t *prompt, const wchar_t *default_dir,
                            wchar_t out[PATH_CAP]) {
    wchar_t line[LINE_CAP];
    for (;;) {
        wprintf(L"%ls\n[%ls]\n> ", prompt, default_dir);
        fflush(stdout);
        if (!fgetws(line, (int)ARRAY_COUNT(line), stdin)) return 0;
        trim_line(line);
        if (!line[0]) {
            if (wcslen(default_dir) + 1 > PATH_CAP) return 0;
            wcscpy(out, default_dir);
        } else if (!normalize_path(line, out)) {
            wprintf(L"That directory path is invalid or too long.\n");
            continue;
        }
        if (!path_is_directory(out)) {
            wprintf(L"Directory not found: %ls\nPlease create it first or choose another.\n", out);
            continue;
        }
        return 1;
    }
}

static int ensure_output_space(const wchar_t *stage, wchar_t directory[PATH_CAP], U64 required,
                               const wchar_t *forbidden_directory) {
    wchar_t choice[32], changed[PATH_CAP];
    U64 available;
    for (;;) {
        if (!get_free_bytes(directory, &available)) {
            print_win_error(L"Could not query free disk space", GetLastError());
        } else if (available >= required) {
            wprintf(L"Disk check for %ls: %I64u MiB free; at least %I64u MiB required.\n",
                    stage, to_mib(available), to_mib(required));
            return 1;
        } else {
            wprintf(L"\nWARNING: Not enough confirmed free space for %ls.\n"
                    L"  Directory: %ls\n  Available: %I64u MiB\n  Minimum workspace: %I64u MiB\n",
                    stage, directory, to_mib(available), to_mib(required));
        }
        wprintf(L"Choose [D]ifferent export directory, [C]ontinue anyway, or [Q]uit: ");
        fflush(stdout);
        if (!fgetws(choice, (int)ARRAY_COUNT(choice), stdin)) return 0;
        trim_line(choice);
        if (towlower(choice[0]) == L'c') return 1;
        if (towlower(choice[0]) == L'q') return 0;
        if (towlower(choice[0]) == L'd') {
            if (!prompt_directory(L"Enter a different export directory", directory, changed)) return 0;
            if (forbidden_directory &&
                (same_path(changed,forbidden_directory) ||
                 same_directory_object(changed,forbidden_directory))) {
                wprintf(L"That directory is the batch input folder and cannot be used for output.\n");
                continue;
            }
            wcscpy(directory, changed);
        }
    }
}

static int build_output_paths(const wchar_t *directory, const wchar_t *stem,
                              wchar_t intermediate[PATH_CAP], wchar_t final[PATH_CAP],
                              wchar_t temporary[PATH_CAP]) {
    wchar_t name[PATH_CAP];
    if (wcslen(stem) + 18 >= ARRAY_COUNT(name)) return 0;
    wcscpy(name, stem); wcscat(name, L"-intermediate.MP4");
    if (!path_join(intermediate, PATH_CAP, directory, name)) return 0;
    wcscpy(name, stem); wcscat(name, L".MP4");
    if (!path_join(final, PATH_CAP, directory, name)) return 0;
    wcscpy(name, stem); wcscat(name, L"-encoding.tmp.MP4");
    if (!path_join(temporary, PATH_CAP, directory, name)) return 0;
    return 1;
}


static int remove_existing_output(const wchar_t *path, const wchar_t *description) {
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 1;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
        fwprintf(stderr, L"ERROR: %ls path is a directory: %ls\n", description, path);
        return 0;
    }
    wprintf(L"%ls already exists:\n  %ls\n", description, path);
    if (!ask_yes_no(L"Overwrite it?", 0)) return 0;
    if (!DeleteFileW(path)) {
        print_win_error(L"Could not remove existing output", GetLastError());
        return 0;
    }
    return 1;
}

static void copy_ascii_value(char *dst, size_t cap, const char *value) {
    size_t n = strcspn(value, "\r\n");
    if (n >= cap) n = cap - 1;
    memcpy(dst, value, n); dst[n] = 0;
}

static U64 parse_u64(const char *s) {
    char *end;
    U64 n;
    if (!s || !*s || strcmp(s, "N/A") == 0) return 0;
    n = _strtoui64(s, &end, 10);
    return end != s ? n : 0;
}

static void parse_video_probe(char *text, ProbeInfo *p) {
    char *line = text;
    while (line && *line) {
        char *next = strchr(line, '\n');
        char *eq;
        if (next) *next++ = 0;
        eq = strchr(line, '=');
        if (eq) {
            *eq++ = 0;
            if (!strcmp(line,"codec_name")) copy_ascii_value(p->codec,sizeof(p->codec),eq);
            else if (!strcmp(line,"codec_tag_string")) copy_ascii_value(p->codec_tag,sizeof(p->codec_tag),eq);
            else if (!strcmp(line,"profile")) copy_ascii_value(p->profile,sizeof(p->profile),eq);
            else if (!strcmp(line,"pix_fmt")) copy_ascii_value(p->pixel_format,sizeof(p->pixel_format),eq);
            else if (!strcmp(line,"avg_frame_rate")) copy_ascii_value(p->avg_frame_rate,sizeof(p->avg_frame_rate),eq);
            else if (!strcmp(line,"r_frame_rate")) copy_ascii_value(p->r_frame_rate,sizeof(p->r_frame_rate),eq);
            else if (!strcmp(line,"sample_aspect_ratio"))
                copy_ascii_value(p->sample_aspect_ratio,sizeof(p->sample_aspect_ratio),eq);
            else if (!strcmp(line,"color_range")) copy_ascii_value(p->color_range,sizeof(p->color_range),eq);
            else if (!strcmp(line,"color_space")) copy_ascii_value(p->color_space,sizeof(p->color_space),eq);
            else if (!strcmp(line,"color_transfer")) copy_ascii_value(p->color_transfer,sizeof(p->color_transfer),eq);
            else if (!strcmp(line,"color_primaries")) copy_ascii_value(p->color_primaries,sizeof(p->color_primaries),eq);
            else if (!strcmp(line,"field_order")) copy_ascii_value(p->field_order,sizeof(p->field_order),eq);
            else if (!strcmp(line,"rotation") &&
                     (*eq=='-' || *eq=='+' || (*eq>='0' && *eq<='9'))) {
                p->display_rotation=atoi(eq);
                p->has_display_rotation=1;
            }
            else if (!strcmp(line,"side_data_type") &&
                     (strstr(eq,"Mastering display") || strstr(eq,"Mastering Display") ||
                      strstr(eq,"Content light") || strstr(eq,"Content Light") ||
                      strstr(eq,"HDR Dynamic") || strstr(eq,"SMPTE 2094") ||
                      strstr(eq,"DOVI") || strstr(eq,"Dolby Vision")))
                p->unsafe_hdr_metadata=1;
            else if (!strcmp(line,"width")) p->width = atoi(eq);
            else if (!strcmp(line,"height")) p->height = atoi(eq);
            else if (!strcmp(line,"level")) p->level = atoi(eq);
            else if (!strcmp(line,"bit_rate")) p->video_bitrate = parse_u64(eq);
        }
        line = next;
    }
}

static int valid_rate(const char *rate) {
    char *end_num, *end_den;
    U64 num, den;
    if (!rate || !*rate) return 0;
    num = _strtoui64(rate, &end_num, 10);
    if (end_num == rate || *end_num != '/') return 0;
    den = _strtoui64(end_num + 1, &end_den, 10);
    return num > 0 && den > 0 && (*end_den == 0 || *end_den == '\r' || *end_den == '\n');
}

static int probe_single_bitrate(const wchar_t *ffprobe, const wchar_t *tool_dir,
                                const wchar_t *file, const wchar_t *selector,
                                const wchar_t *entries, U64 *result) {
    const wchar_t *args[10];
    char capture[CAPTURE_CAP];
    DWORD code;
    char *eq;
    int n = 0;
    args[n++]=ffprobe; args[n++]=L"-v"; args[n++]=L"error";
    if (selector) { args[n++]=L"-select_streams"; args[n++]=selector; }
    args[n++]=L"-show_entries"; args[n++]=entries;
    args[n++]=L"-of"; args[n++]=L"default=noprint_wrappers=1:nokey=0"; args[n++]=file;
    if (!run_capture(ffprobe,args,n,tool_dir,capture,sizeof(capture),&code) || code != 0) return 0;
    eq = strchr(capture, '=');
    if (!eq) return 0;
    *result = parse_u64(eq + 1);
    return *result != 0;
}

static int probe_total_audio_bitrate(const wchar_t *ffprobe, const wchar_t *tool_dir,
                                     const wchar_t *file, U64 *result) {
    const wchar_t *args[] = {
        NULL,L"-v",L"error",L"-select_streams",L"a",L"-show_entries",
        L"stream=index,bit_rate",L"-of",L"compact=p=0:nk=0",NULL
    };
    char capture[CAPTURE_CAP], *line;
    DWORD code;
    U64 total=0;
    args[0]=ffprobe; args[9]=file;
    if (!run_capture(ffprobe,args,(int)ARRAY_COUNT(args),tool_dir,capture,sizeof(capture),&code) || code!=0)
        return 0;
    line=capture;
    while (line && *line) {
        char *next=strchr(line,'\n');
        char *bitrate_field;
        U64 bitrate=0;
        if (next) *next++=0;
        bitrate_field=strstr(line,"bit_rate=");
        if (*line && (!bitrate_field ||
            !(bitrate=parse_u64(bitrate_field+strlen("bit_rate="))) ||
            total>(~(U64)0)-bitrate)) return 0;
        if (*line) total+=bitrate;
        line=next;
    }
    *result=total;
    return 1;
}

static const char *compact_field_value(const char *line, const char *field) {
    const char *match=line;
    size_t length=strlen(field);
    while ((match=strstr(match,field))!=NULL) {
        if (match==line || match[-1]=='|') return match+length;
        ++match;
    }
    return NULL;
}

static int probe_audio_streams(const wchar_t *ffprobe, const wchar_t *tool_dir,
                               const wchar_t *file, AudioInfo *info) {
    const wchar_t *args[] = {
        NULL,L"-v",L"quiet",L"-select_streams",L"a",L"-show_entries",
        L"stream=index,codec_name,sample_rate,channels",
        L"-of",L"compact=p=0:nk=0",NULL
    };
    char capture[CAPTURE_CAP], *line;
    DWORD code;
    memset(info,0,sizeof(*info));
    args[0]=ffprobe; args[9]=file;
    if (!run_capture(ffprobe,args,(int)ARRAY_COUNT(args),tool_dir,capture,sizeof(capture),&code) ||
        code!=0)
        return -1;
    line=capture;
    while (line && *line) {
        char *next=strchr(line,'\n');
        const char *index_field, *codec_field, *rate_field, *channels_field, *end;
        char codec[64];
        size_t codec_length;
        U64 sample_rate;
        int channels;
        if (next) *next++=0;
        index_field=compact_field_value(line,"index=");
        if (!index_field) { line=next; continue; }
        codec_field=compact_field_value(line,"codec_name=");
        rate_field=compact_field_value(line,"sample_rate=");
        channels_field=compact_field_value(line,"channels=");
        if (!codec_field || !rate_field || !channels_field) return -1;
        end=strchr(codec_field,'|');
        codec_length=end?(size_t)(end-codec_field):strcspn(codec_field,"\r\n");
        if (!codec_length || codec_length>=sizeof(codec)) return -1;
        memcpy(codec,codec_field,codec_length); codec[codec_length]=0;
        sample_rate=parse_u64(rate_field);
        channels=atoi(channels_field);
        if (info->count>=MAX_AUDIO_STREAMS || !sample_rate || channels<=0) return -1;
        if (_snprintf(info->signature[info->count],AUDIO_SIGNATURE_CAP,
                      "%s|%I64u|%d",codec,sample_rate,channels)<0) return -1;
        ++info->count;
        line=next;
    }
    return info->count;
}

static void print_audio_streams(const AudioInfo *info) {
    int i;
    wprintf(L"Recovered audio streams: %d",info->count);
    if (info->count) wprintf(L" (");
    for (i=0;i<info->count;++i) {
        const char *end=strchr(info->signature[i],'|');
        size_t length=end?(size_t)(end-info->signature[i]):strlen(info->signature[i]);
        wprintf(L"%.*hs%ls",(int)length,info->signature[i],i+1<info->count?L", ":L"");
    }
    if (info->count) wprintf(L")");
    wprintf(L"\n");
}

static int matching_audio_streams(const AudioInfo *expected, const AudioInfo *actual) {
    int i;
    if (expected->count!=actual->count) return 0;
    for (i=0;i<expected->count;++i)
        if (strcmp(expected->signature[i],actual->signature[i])) return 0;
    return 1;
}

static int parse_frame_structure_capture(char *capture, ProbeInfo *p) {
    char *line=capture;
    int frames=0, non_intra=0;
    p->all_intra=0; p->all_intra_checked=0;
    while (line && *line) {
        char *next=strchr(line,'\n');
        char *cursor=line;
        if (next) *next++=0;
        while (*cursor==' ' || *cursor=='\t' || *cursor=='\r' || *cursor==',') ++cursor;
        if (*cursor=='I' || *cursor=='P' || *cursor=='B') {
            ++frames;
            if (*cursor!='I') non_intra=1;
        }
        line=next;
    }
    if (frames>=2) {
        p->all_intra_checked=1;
        p->all_intra=!non_intra;
    } else if (frames>0 && strstr(p->profile,"Intra")) {
        p->all_intra_checked=1;
        p->all_intra=1;
    }
    return p->all_intra_checked;
}

static int probe_frame_structure(const wchar_t *ffprobe, const wchar_t *tool_dir,
                                 const wchar_t *file, ProbeInfo *p) {
    const wchar_t *args[] = {
        NULL,L"-v",L"error",L"-select_streams",L"v:0",L"-read_intervals",L"%+#240",
        L"-show_entries",L"frame=pict_type",L"-of",L"csv=p=0",NULL
    };
    char capture[CAPTURE_CAP];
    DWORD code=(DWORD)-1;
    args[0]=ffprobe; args[11]=file;
    capture[0]=0;
    if (!run_capture(ffprobe,args,(int)ARRAY_COUNT(args),tool_dir,capture,sizeof(capture),&code) || code!=0)
        return 0;
    return parse_frame_structure_capture(capture,p);
}

static int probe_video(const wchar_t *ffprobe, const wchar_t *tool_dir,
                       const wchar_t *file, ProbeInfo *p, int calculate_bitrate) {
    const wchar_t *args[] = {
        NULL,L"-v",L"error",L"-select_streams",L"v:0",L"-show_entries",
        L"stream=codec_name,codec_tag_string,profile,level,pix_fmt,width,height,sample_aspect_ratio,avg_frame_rate,r_frame_rate,bit_rate,color_range,color_space,color_transfer,color_primaries,field_order:stream_side_data=side_data_type,rotation",
        L"-of",L"default=noprint_wrappers=1:nokey=0",NULL
    };
    char capture[CAPTURE_CAP];
    DWORD code;
    memset(p, 0, sizeof(*p));
    args[0] = ffprobe; args[9] = file;
    if (!run_capture(ffprobe,args,(int)ARRAY_COUNT(args),tool_dir,capture,sizeof(capture),&code) || code != 0) {
        fwprintf(stderr,L"ERROR: ffprobe could not read a usable MP4 video stream.\n%hs\n",capture);
        return 0;
    }
    parse_video_probe(capture,p);
    if (!p->codec[0]) {
        fwprintf(stderr,L"ERROR: ffprobe did not find a usable video stream.\n");
        return 0;
    }
    if (calculate_bitrate && !p->video_bitrate) {
        probe_single_bitrate(ffprobe,tool_dir,file,NULL,L"format=bit_rate",&p->format_bitrate);
        if (probe_total_audio_bitrate(ffprobe,tool_dir,file,&p->audio_bitrate) &&
            p->format_bitrate > p->audio_bitrate)
            p->video_bitrate = p->format_bitrate - p->audio_bitrate;
    }
    return 1;
}

static int probe_reference(const wchar_t *ffprobe, const wchar_t *tool_dir,
                           const wchar_t *file, ProbeInfo *p) {
    if (!probe_video(ffprobe,tool_dir,file,p,1)) return 0;
    if (!probe_frame_structure(ffprobe,tool_dir,file,p))
        wprintf(L"WARNING: ffprobe could not classify the reference GOP structure.\n");
    return 1;
}

static int get_file_fingerprint(const wchar_t *path, FileFingerprint *fingerprint) {
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE file=CreateFileW(path,FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                            NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if (file==INVALID_HANDLE_VALUE) return 0;
    if (!GetFileInformationByHandle(file,&info) ||
        (info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(file);
        return 0;
    }
    CloseHandle(file);
    fingerprint->volume_serial=info.dwVolumeSerialNumber;
    fingerprint->file_index_high=info.nFileIndexHigh;
    fingerprint->file_index_low=info.nFileIndexLow;
    if (!fingerprint->file_index_high && !fingerprint->file_index_low) {
        U64 path_hash=path_identity_hash(path);
        fingerprint->file_index_high=(DWORD)(path_hash>>32);
        fingerprint->file_index_low=(DWORD)path_hash;
        if (!fingerprint->file_index_high && !fingerprint->file_index_low)
            fingerprint->file_index_low=1;
    }
    fingerprint->size=((U64)info.nFileSizeHigh<<32)|(U64)info.nFileSizeLow;
    fingerprint->write_time=((U64)info.ftLastWriteTime.dwHighDateTime<<32)|
                            (U64)info.ftLastWriteTime.dwLowDateTime;
    return 1;
}

static int fingerprints_equal(const FileFingerprint *a, const FileFingerprint *b) {
    return a->volume_serial==b->volume_serial &&
           a->file_index_high==b->file_index_high &&
           a->file_index_low==b->file_index_low && a->size==b->size &&
           a->write_time==b->write_time;
}

static void store_marker_fingerprint(unsigned char *record,
                                     const FileFingerprint *fingerprint) {
    write_le32(record,fingerprint->volume_serial);
    write_le32(record+4,fingerprint->file_index_high);
    write_le32(record+8,fingerprint->file_index_low);
    write_le32(record+12,0);
    write_le64(record+16,fingerprint->size);
    write_le64(record+24,fingerprint->write_time);
}

static int load_marker_fingerprint(const unsigned char *record,
                                   FileFingerprint *fingerprint) {
    if (read_le32(record+12)!=0) return 0;
    fingerprint->volume_serial=read_le32(record);
    fingerprint->file_index_high=read_le32(record+4);
    fingerprint->file_index_low=read_le32(record+8);
    fingerprint->size=read_le64(record+16);
    fingerprint->write_time=read_le64(record+24);
    return 1;
}

static int resume_completed_intermediate(const wchar_t *ffprobe, const wchar_t *tool_dir,
                                         const wchar_t *marker, const wchar_t *good,
                                         const wchar_t *broken, const wchar_t *intermediate,
                                         int recovery_mode) {
    static const unsigned char magic[16]="RSVMP4READY0001";
    unsigned char record[MARKER_BYTES];
    FileFingerprint marked_good, marked_broken, marked_intermediate;
    FileFingerprint actual_good, actual_broken, actual_intermediate;
    U64 size;
    ProbeInfo video;
    HANDLE file;
    DWORD attrs=GetFileAttributesW(marker);
    if (attrs==INVALID_FILE_ATTRIBUTES) return 0;
    if (attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) return -1;
    file=CreateFileW(marker,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                     NULL,OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (file==INVALID_HANDLE_VALUE) return -1;
    if (!get_handle_size(file,&size) || size!=MARKER_BYTES ||
        !read_exact(file,record,MARKER_BYTES)) {
        CloseHandle(file);
        return -1;
    }
    CloseHandle(file);
    if (memcmp(record,magic,sizeof(magic)) || read_le32(record+16)!=1U ||
        read_le32(record+20)!=MARKER_BYTES || read_le32(record+24)!=(uint32_t)recovery_mode ||
        read_le32(record+28)!=0 ||
        !load_marker_fingerprint(record+32,&marked_good) ||
        !load_marker_fingerprint(record+64,&marked_broken) ||
        !load_marker_fingerprint(record+96,&marked_intermediate) ||
        !get_file_fingerprint(good,&actual_good) ||
        !get_file_fingerprint(broken,&actual_broken) ||
        !get_file_fingerprint(intermediate,&actual_intermediate) ||
        !actual_intermediate.size ||
        !fingerprints_equal(&marked_good,&actual_good) ||
        !fingerprints_equal(&marked_broken,&actual_broken) ||
        !fingerprints_equal(&marked_intermediate,&actual_intermediate)) return -1;
    if (!probe_video(ffprobe,tool_dir,intermediate,&video,0)) return -1;
    return 1;
}

static int seal_completed_intermediate(const wchar_t *ffprobe, const wchar_t *tool_dir,
                                       const wchar_t *marker, const wchar_t *marker_temp,
                                       const wchar_t *good, const wchar_t *broken,
                                       const wchar_t *intermediate, int recovery_mode,
                                       const FileFingerprint *good_before,
                                       const FileFingerprint *broken_before) {
    static const unsigned char magic[16]="RSVMP4READY0001";
    unsigned char record[MARKER_BYTES];
    FileFingerprint good_after, broken_after, intermediate_fingerprint;
    ProbeInfo video;
    HANDLE intermediate_file=INVALID_HANDLE_VALUE, marker_file=INVALID_HANDLE_VALUE;
    DWORD error=NO_ERROR;
    int ok=0;
    if (!get_file_fingerprint(good,&good_after) ||
        !get_file_fingerprint(broken,&broken_after) ||
        !fingerprints_equal(good_before,&good_after) ||
        !fingerprints_equal(broken_before,&broken_after)) {
        fwprintf(stderr,L"ERROR: An input file changed while recovery was running.\n");
        return 0;
    }
    intermediate_file=CreateFileW(intermediate,GENERIC_READ|GENERIC_WRITE,
                                   FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                                   NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if (intermediate_file==INVALID_HANDLE_VALUE || !FlushFileBuffers(intermediate_file)) {
        error=GetLastError();
        if (intermediate_file!=INVALID_HANDLE_VALUE) CloseHandle(intermediate_file);
        print_win_error(L"Could not flush the recovered intermediate",error);
        return 0;
    }
    CloseHandle(intermediate_file);
    if (!get_file_fingerprint(intermediate,&intermediate_fingerprint) ||
        !intermediate_fingerprint.size) return 0;
    if (!probe_video(ffprobe,tool_dir,intermediate,&video,0)) return 0;
    memset(record,0,sizeof(record));
    memcpy(record,magic,sizeof(magic));
    write_le32(record+16,1U);
    write_le32(record+20,MARKER_BYTES);
    write_le32(record+24,(uint32_t)recovery_mode);
    store_marker_fingerprint(record+32,&good_after);
    store_marker_fingerprint(record+64,&broken_after);
    store_marker_fingerprint(record+96,&intermediate_fingerprint);
    DeleteFileW(marker_temp);
    marker_file=CreateFileW(marker_temp,GENERIC_WRITE,0,NULL,CREATE_NEW,
                            FILE_ATTRIBUTE_HIDDEN|FILE_FLAG_WRITE_THROUGH,NULL);
    if (marker_file==INVALID_HANDLE_VALUE ||
        !write_exact(marker_file,record,MARKER_BYTES) || !FlushFileBuffers(marker_file)) {
        error=GetLastError();
        goto done;
    }
    CloseHandle(marker_file); marker_file=INVALID_HANDLE_VALUE;
    if (!MoveFileExW(marker_temp,marker,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)) {
        error=GetLastError();
        goto done;
    }
    ok=1;
done:
    if (marker_file!=INVALID_HANDLE_VALUE) CloseHandle(marker_file);
    if (!ok) {
        print_win_error(L"Could not commit the recovery completion marker",error);
        DeleteFileW(marker_temp);
    }
    return ok;
}

static int ascii_to_wide(const char *text, wchar_t *out, size_t cap) {
    size_t i, n = strlen(text);
    if (n + 1 > cap) return 0;
    for (i = 0; i < n; ++i) {
        if ((unsigned char)text[i] > 0x7fU) return 0;
        out[i] = (wchar_t)(unsigned char)text[i];
    }
    out[n] = 0;
    return 1;
}

static int split_custom_arguments(const wchar_t *text, wchar_t *storage, size_t storage_cap,
                                  const wchar_t **arguments, int argument_cap) {
    const wchar_t *p=text;
    wchar_t *write=storage, *end=storage+storage_cap;
    int count=0;
    while (*p) {
        int quoted=0;
        while (*p==L' ' || *p==L'\t') ++p;
        if (!*p) break;
        if (count>=argument_cap || write>=end) return -1;
        arguments[count++]=write;
        while (*p) {
            size_t slashes=0, i;
            if (!quoted && (*p==L' ' || *p==L'\t')) break;
            while (*p==L'\\') { ++slashes; ++p; }
            if (*p==L'"') {
                for (i=0;i<slashes/2;++i) {
                    if (write+1>=end) return -1;
                    *write++=L'\\';
                }
                if (slashes&1U) {
                    if (write+1>=end) return -1;
                    *write++=L'"'; ++p;
                } else if (quoted && p[1]==L'"') {
                    if (write+1>=end) return -1;
                    *write++=L'"'; p+=2;
                } else {
                    quoted=!quoted; ++p;
                }
            } else {
                for (i=0;i<slashes;++i) {
                    if (write+1>=end) return -1;
                    *write++=L'\\';
                }
                if (!*p || (!quoted && (*p==L' ' || *p==L'\t'))) break;
                if (write+1>=end) return -1;
                *write++=*p++;
            }
        }
        if (quoted || write>=end) return -1;
        *write++=0;
        while (*p==L' ' || *p==L'\t') ++p;
    }
    return count;
}

static int validate_custom_untrunc_arguments(const wchar_t *text) {
    wchar_t storage[CUSTOM_UNTRUNC_CAP];
    const wchar_t *arguments[MAX_CUSTOM_UNTRUNC_ARGS];
    int count, i;
    if (!text || !text[0]) {
        fwprintf(stderr,L"ERROR: Custom untrunc mode requires at least one argument.\n");
        return 0;
    }
    count=split_custom_arguments(text,storage,ARRAY_COUNT(storage),arguments,
                                 ARRAY_COUNT(arguments));
    if (count<=0) {
        fwprintf(stderr,L"ERROR: Custom untrunc arguments contain unmatched quotes, are too long,\n"
                         L"or exceed %d arguments.\n",MAX_CUSTOM_UNTRUNC_ARGS);
        return 0;
    }
    for (i=0;i<count;++i) {
        if (!_wcsicmp(arguments[i],L"-dst")) {
            fwprintf(stderr,L"ERROR: Do not include -dst in custom untrunc flags.\n"
                             L"The wrapper appends the managed output and input paths.\n");
            return 0;
        }
    }
    return 1;
}

static int run_untrunc(const wchar_t *tool_dir, const wchar_t *good, const wchar_t *broken,
                       const wchar_t *intermediate, int tooling_mode,
                       const wchar_t *custom_text) {
    wchar_t exe[PATH_CAP], custom_storage[CUSTOM_UNTRUNC_CAP];
    const wchar_t *args[MAX_CUSTOM_UNTRUNC_ARGS+6];
    DWORD code = (DWORD)-1;
    U64 size;
    int n=1, custom_count=0, i;
    if (!path_join(exe,PATH_CAP,tool_dir,L"untrunc.exe")) return 0;
    args[0]=exe;
    if (tooling_mode==TOOLING_RSV) {
        /* This untrunc build rejects -rsv-ben when combined with -s or -dyn. */
        args[n++]=L"-rsv-ben"; args[n++]=L"-sm";
    } else if (tooling_mode==TOOLING_CLASSIC) {
        args[n++]=L"-sm"; args[n++]=L"-dyn"; args[n++]=L"-s";
    } else {
        if (!validate_custom_untrunc_arguments(custom_text)) return 0;
        custom_count=split_custom_arguments(custom_text,custom_storage,
                                             ARRAY_COUNT(custom_storage),args+n,
                                             MAX_CUSTOM_UNTRUNC_ARGS);
        if (custom_count<=0) return 0;
        n+=custom_count;
        wprintf(L"Running untrunc with custom flags: %ls\n",custom_text);
    }
    args[n++]=L"-dst";
    args[n++]=intermediate;
    args[n++]=good;
    args[n++]=broken;
    for (i=1;i<n;++i) {
        if (!args[i]) return 0;
    }
    if (!run_process(exe,args,n,tool_dir,1,&code) || code != 0) {
        fwprintf(stderr,L"ERROR: untrunc failed (exit code %lu).\n",code);
        return 0;
    }
    if (!get_file_size(intermediate,&size) || !size) {
        fwprintf(stderr,L"ERROR: untrunc reported success but did not create a usable intermediate file.\n");
        return 0;
    }
    return 1;
}

static int color_value_known(const char *s) {
    return s[0] && strcmp(s,"unknown") && strcmp(s,"unspecified") && strcmp(s,"reserved");
}
