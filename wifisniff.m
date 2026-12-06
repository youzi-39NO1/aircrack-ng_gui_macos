#import <CoreWLAN/CoreWLAN.h>
#import <Foundation/Foundation.h>
#include <pcap/pcap.h>

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static volatile sig_atomic_t stop_requested = 0;
static pcap_t *capture_handle = NULL;

static void handle_signal(int signal_number) {
    (void)signal_number;
    stop_requested = 1;
    if (capture_handle != NULL) {
        pcap_breakloop(capture_handle);
    }
}

static void install_signal_handlers(void) {
    struct sigaction action = {0};
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
}

static void print_usage(const char *program) {
    fprintf(stderr,
            "用法: %s -i <接口> -c <信道> -o <pcap 文件>\n"
            "选项:\n"
            "  -i <接口>       Wi-Fi 接口，默认 en0\n"
            "  -c <信道>       监听信道，例如 1、6、36\n"
            "  -o <文件>       输出 pcap 文件路径\n"
            "  -h               显示帮助\n",
            program);
}

static int parse_channel(const char *value, NSInteger *channel) {
    char *end = NULL;
    errno = 0;
    long parsed = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed < 1 || parsed > 233) {
        return 0;
    }
    *channel = (NSInteger)parsed;
    return 1;
}

static int set_channel(NSString *interface_name, NSInteger channel_number) {
    CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
    CWInterface *interface = [client interfaceWithName:interface_name];
    if (interface == nil) {
        fprintf(stderr, "找不到 Wi-Fi 接口: %s\n", interface_name.UTF8String);
        return -1;
    }

    NSSet<CWChannel *> *supported_channels = [interface supportedWLANChannels];
    CWChannelBand target_band = channel_number <= 14 ? kCWChannelBand2GHz : kCWChannelBand5GHz;
    CWChannel *target = nil;
    for (CWChannel *candidate in supported_channels) {
        if (candidate.channelNumber != channel_number || candidate.channelBand != target_band) {
            continue;
        }
        if (candidate.channelWidth == kCWChannelWidth20MHz) {
            target = candidate;
            break;
        }
        if (target == nil) {
            target = candidate;
        }
    }

    if (target == nil) {
        fprintf(stderr, "接口 %s 不支持信道 %ld\n", interface_name.UTF8String,
                (long)channel_number);
        return -1;
    }

    NSError *error = nil;
    if (![interface setWLANChannel:target error:&error]) {
        const char *message = error != nil ? error.localizedDescription.UTF8String : "未知错误";
        if (error != nil && error.code == kCWNotSupportedErr) {
            fprintf(stderr, "警告: 当前 macOS 驱动不支持程序切换信道 %ld，将继续监听当前驱动信道: %s\n",
                    (long)channel_number, message);
            return 0;
        }
        fprintf(stderr, "设置接口 %s 到信道 %ld 失败: %s\n", interface_name.UTF8String,
                (long)channel_number, message);
        return -1;
    }
    return 1;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *interface_arg = "en0";
        const char *output_path = NULL;
        NSInteger channel_number = 0;
        int option;

        while ((option = getopt(argc, argv, "i:c:o:h")) != -1) {
            switch (option) {
                case 'i':
                    interface_arg = optarg;
                    break;
                case 'c':
                    if (!parse_channel(optarg, &channel_number)) {
                        fprintf(stderr, "无效信道: %s\n", optarg);
                        return 2;
                    }
                    break;
                case 'o':
                    output_path = optarg;
                    break;
                case 'h':
                    print_usage(argv[0]);
                    return 0;
                default:
                    print_usage(argv[0]);
                    return 2;
            }
        }

        if (channel_number == 0 || output_path == NULL) {
            print_usage(argv[0]);
            return 2;
        }

        NSString *interface_name = [NSString stringWithUTF8String:interface_arg];
        if (interface_name == nil) {
            fprintf(stderr, "接口名称不是有效的 UTF-8 字符串\n");
            return 2;
        }

        capture_handle = pcap_create(interface_arg, NULL);
        if (capture_handle == NULL) {
            fprintf(stderr, "创建抓包句柄失败\n");
            return 1;
        }
        install_signal_handlers();

        int can_monitor = pcap_can_set_rfmon(capture_handle);
        if (can_monitor <= 0) {
            if (can_monitor == 0) {
                fprintf(stderr, "接口 %s 不支持 monitor mode\n", interface_arg);
            } else {
                fprintf(stderr, "无法检查接口 %s 的 monitor mode: %s\n", interface_arg,
                        pcap_geterr(capture_handle));
            }
            pcap_close(capture_handle);
            capture_handle = NULL;
            return 1;
        }

        pcap_set_snaplen(capture_handle, 262144);
        pcap_set_promisc(capture_handle, 1);
        pcap_set_timeout(capture_handle, 1000);
        pcap_set_immediate_mode(capture_handle, 1);
        int status = pcap_set_rfmon(capture_handle, 1);
        if (status != 0) {
            fprintf(stderr, "请求 monitor mode 失败: %s\n", pcap_statustostr(status));
            pcap_close(capture_handle);
            capture_handle = NULL;
            return 1;
        }

        status = pcap_activate(capture_handle);
        if (status < 0) {
            fprintf(stderr, "激活抓包失败: %s\n", pcap_geterr(capture_handle));
            pcap_close(capture_handle);
            capture_handle = NULL;
            return 1;
        }
        if (status > 0) {
            fprintf(stderr, "抓包警告: %s\n", pcap_statustostr(status));
        }

        int link_type = pcap_datalink(capture_handle);
        if (link_type != DLT_IEEE802_11 && link_type != DLT_IEEE802_11_RADIO &&
            link_type != DLT_IEEE802_11_RADIO_AVS) {
            const char *link_name = pcap_datalink_val_to_name(link_type);
            fprintf(stderr, "接口没有提供原始 802.11 数据（链路类型: %s）\n",
                    link_name != NULL ? link_name : "unknown");
            pcap_close(capture_handle);
            capture_handle = NULL;
            return 1;
        }

        int channel_status = set_channel(interface_name, channel_number);
        if (channel_status < 0) {
            pcap_close(capture_handle);
            capture_handle = NULL;
            return 1;
        }

        pcap_dumper_t *dumper = pcap_dump_open(capture_handle, output_path);
        if (dumper == NULL) {
            fprintf(stderr, "打开输出文件失败: %s\n", pcap_geterr(capture_handle));
            pcap_close(capture_handle);
            capture_handle = NULL;
            return 1;
        }

        printf("监听已启动: interface=%s requested_channel=%ld output=%s\n", interface_arg,
               (long)channel_number, output_path);
        fflush(stdout);

        while (!stop_requested) {
            status = pcap_dispatch(capture_handle, -1, pcap_dump,
                                   (unsigned char *)dumper);
            if (status == PCAP_ERROR_BREAK) {
                break;
            }
            if (status < 0) {
                fprintf(stderr, "读取抓包数据失败: %s\n", pcap_geterr(capture_handle));
                pcap_dump_close(dumper);
                pcap_close(capture_handle);
                capture_handle = NULL;
                return 1;
            }
        }

        pcap_dump_flush(dumper);
        pcap_dump_close(dumper);
        pcap_close(capture_handle);
        capture_handle = NULL;
        printf("监听已停止\n");
        return 0;
    }
}
