import tkinter as tk
from tkinter import ttk
from subprocess import Popen, PIPE, STDOUT
from tkinter import filedialog
import queue
import threading
import subprocess

is_listening = False
application_closing = False
output_queue = queue.Queue()


def append_output(text_box, message):
    if application_closing:
        return
    output_queue.put((text_box, message))


def drain_output_queue():
    if application_closing:
        return
    try:
        while True:
            text_box, message = output_queue.get_nowait()
            text_box.insert(tk.END, message)
            text_box.see(tk.END)
    except queue.Empty:
        pass
    root.after(50, drain_output_queue)


def execute_command(text_box, password, cmd):
    process = Popen(cmd, shell=True, stdout=PIPE, stderr=STDOUT, text=True)
    while True:
        output = process.stdout.readline()
        if output:
            append_output(text_box, output)
        elif process.poll() is not None:
            break


def start_or_stop_capture(text_box, password, selected_channel):
    global is_listening
    if is_listening:
        append_output(text_box, "正在停止监听...\n")
        button2.config(text="正在停止...", state=tk.DISABLED)
        threading.Thread(target=stop_wireless_sniffer, args=(text_box,), daemon=True).start()
        return

    try:
        channel = int(selected_channel)
    except ValueError:
        append_output(text_box, "信道必须是数字。\n")
        return

    if not 1 <= channel <= 233:
        append_output(text_box, "信道必须在 1 到 233 之间。\n")
        return

    is_listening = True
    append_output(text_box, "正在打开 Wireless Diagnostics → Sniffer...\n")
    button2.config(text="正在打开...", state=tk.DISABLED)
    threading.Thread(target=start_wireless_sniffer, args=(text_box, channel), daemon=True).start()


def run_osascript(script):
    try:
        return subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            ["/usr/bin/osascript"], 124, "", "AppleScript 超时，可能卡在辅助功能授权或 Wireless Diagnostics 欢迎窗口"
        )


def start_wireless_sniffer(text_box, channel):
    script = f'''tell application "Wireless Diagnostics" to activate
tell application "System Events"
    repeat 30 times
        if exists process "Wireless Diagnostics" then exit repeat
        delay 0.2
    end repeat
    tell process "Wireless Diagnostics"
        if exists window 1 then
            if (count of buttons of window 1) is equal to 2 then
                click button 2 of window 1
            end if
        end if
        delay 0.5
        set foundSnifferMenuItem to false
        repeat with menuBarItem in menu bar items of menu bar 1
            try
                repeat with menuItem in menu items of menu 1 of menuBarItem
                    set menuItemName to name of menuItem
                    if menuItemName contains "Sniff" or menuItemName contains "嗅" then
                        click menuItem
                        set foundSnifferMenuItem to true
                        exit repeat
                    end if
                end repeat
            end try
            if foundSnifferMenuItem then exit repeat
        end repeat
        if not foundSnifferMenuItem then error "找不到 Sniffer/嗅探器菜单项"
        repeat 30 times
            if exists window 1 then exit repeat
            delay 0.2
        end repeat
        if not (exists window 1) then error "找不到 Sniffer 窗口"
        set snifferWindow to window 1
        set channelPopup to pop up button 1 of snifferWindow
        click channelPopup
        set selectedChannel to false
        repeat with channelItem in menu items of menu 1 of channelPopup
            if name of channelItem starts with "{channel}" then
                click channelItem
                set selectedChannel to true
                exit repeat
            end if
        end repeat
        if not selectedChannel then key code 53
        click button 1 of snifferWindow
    end tell
end tell'''
    result = run_osascript(script)
    root.after(0, lambda: wireless_sniffer_started(text_box, channel, result))


def wireless_sniffer_started(text_box, channel, result):
    global is_listening
    if result.returncode == 0:
        button2.config(text="停止监听", state=tk.NORMAL)
        append_output(text_box, f"Wireless Diagnostics Sniffer 已启动，信道 {channel}。停止后文件会写入 /var/tmp。\n")
    else:
        is_listening = False
        button2.config(text="开始监听", state=tk.NORMAL)
        message = result.stderr.strip() or result.stdout.strip() or f"退出码 {result.returncode}"
        append_output(text_box, f"自动打开 Sniffer 失败: {message}\n请给当前 Python/Terminal 开启辅助功能权限。\n")


def stop_wireless_sniffer(text_box):
    global is_listening
    script = '''tell application "System Events"
    tell process "Wireless Diagnostics"
        if exists window 1 then click button 1 of window 1
    end tell
end tell'''
    result = run_osascript(script)
    root.after(0, lambda: wireless_sniffer_stopped(text_box, result))


def wireless_sniffer_stopped(text_box, result):
    global is_listening
    is_listening = False
    button2.config(text="开始监听", state=tk.NORMAL)
    if result.returncode == 0:
        append_output(text_box, "Sniffer 已停止，系统抓包文件已写入 /var/tmp。\n")
    else:
        message = result.stderr.strip() or result.stdout.strip() or f"退出码 {result.returncode}"
        append_output(text_box, f"停止 Sniffer 失败: {message}\n")


def close_application():
    global application_closing
    application_closing = True
    if is_listening:
        run_osascript('tell application "System Events" to tell process "Wireless Diagnostics" to if exists window 1 then click button 1 of window 1')
    root.destroy()


def open_capture_folder():
    subprocess.run(["open", "/private/tmp"])


def parse_capture():
    text_box.insert(tk.END, "开始解析抓包文件...\n")
    cmd = f"echo {password_entry.get()} | sudo -S aircrack-ng {pack_path_entry.get()} "
    threading.Thread(target=execute_command, args=(text_box, password_entry.get(), cmd)).start()


def select_dictionary_file():
    file_path = filedialog.askopenfilename()
    dictionary_path_entry.delete(0, tk.END)
    dictionary_path_entry.insert(0, file_path)


def select_pack_file():
    file_path = filedialog.askopenfilename()
    pack_path_entry.delete(0, tk.END)
    pack_path_entry.insert(0, file_path)


def start_cracking():
    text_box.insert(tk.END, "开始破解...\n")
    command_to_run = f"echo {password_entry.get()} | sudo -S aircrack-ng -w {dictionary_path_entry.get()} -b {wifi_BSSID_entry.get()} {pack_path_entry.get()}"
    open_new_terminal_and_run_command(command_to_run)


def open_new_terminal_and_run_command(command):
    apple_script = f'tell app "Terminal" to do script "{command}"'
    subprocess.run(["osascript", "-e", apple_script])


root = tk.Tk()
root.title("WI-FI暴力破解-by柚子studio")

left_frame = tk.Frame(root)
left_frame.pack(side=tk.LEFT, padx=10, pady=10)

right_frame = tk.Frame(root)
right_frame.pack(side=tk.RIGHT, padx=10, pady=10)


password_label = ttk.Label(root, text="输入管理员密码")
password_label.pack(side=tk.TOP)
password_entry = ttk.Entry(root, show="*")
password_entry.pack(side=tk.TOP)

ch_label = ttk.Label(root, text="选择WiFi信道")
ch_label.pack(side=tk.TOP)
wifi_channels = [
    *range(1, 15),
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128,
    132, 136, 140, 144, 149, 153, 157, 161, 165,
]
ch_entry = ttk.Combobox(root, values=[str(channel) for channel in wifi_channels])
ch_entry.pack(side=tk.TOP)
ch_entry.set("1")

text_box = tk.Text(root, wrap='word', height=20, width=120)
text_box.pack(side=tk.BOTTOM)
root.after(0, drain_output_queue)

install_button = tk.Button(root, text="安装aircrack-ng",
                           command=lambda: threading.Thread(target=execute_command,
                                                            args=(text_box, password_entry.get(),
                                                                  "brew install aircrack-ng")).start())
install_button.pack(side=tk.TOP)

scan_button = tk.Button(root, text="开始扫描",
                        command=lambda: threading.Thread(target=execute_command,
                                                         args=(text_box, password_entry.get(),
                                                               f"echo {password_entry.get()} | sudo -S /System/Library/PrivateFrameworks/Apple80211.framework/Versions/A/Resources/airport -s")).start())
scan_button.pack(side=tk.TOP)

button2 = tk.Button(root, text="开始监听",
                    command=lambda: start_or_stop_capture(text_box, password_entry.get(), ch_entry.get()))
button2.pack(side=tk.TOP)

open_folder_button = tk.Button(root, text="打开抓包路径", command=open_capture_folder)
open_folder_button.pack(side=tk.TOP)

parse_button = tk.Button(right_frame, text="抓包解析", command=parse_capture)
parse_button.pack(side=tk.TOP, pady=5)

pack_path_label = ttk.Label(right_frame, text="选择抓包文件路径")
pack_path_label.pack(side=tk.TOP, pady=5)

pack_path_entry = ttk.Entry(right_frame)
pack_path_entry.pack(side=tk.TOP, pady=5)

select_pack_button = tk.Button(right_frame, text="浏览", command=select_pack_file)
select_pack_button.pack(side=tk.TOP, pady=5)

dictionary_path_label = ttk.Label(right_frame, text="选择字典文件路径")
dictionary_path_label.pack(side=tk.TOP, pady=5)

dictionary_path_entry = ttk.Entry(right_frame)
dictionary_path_entry.pack(side=tk.TOP, pady=5)

select_dictionary_button = tk.Button(right_frame, text="浏览", command=select_dictionary_file)
select_dictionary_button.pack(side=tk.TOP, pady=5)

wifi_BSSID_label = ttk.Label(right_frame, text="输入BSSID")
wifi_BSSID_label.pack(side=tk.TOP, pady=5)

wifi_BSSID_entry = ttk.Entry(right_frame)
wifi_BSSID_entry.pack(side=tk.TOP, pady=5)


start_cracking_button = tk.Button(right_frame, text="开始破解", command=start_cracking)
start_cracking_button.pack(side=tk.TOP, pady=5)

root.protocol("WM_DELETE_WINDOW", close_application)
root.mainloop()
