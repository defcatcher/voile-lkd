/* Window witness of the Wine stage: registers a class, shows a small window, paints it from a timer and leaves.
 * Exit code 44 when every step worked; "stay N" keeps the window N seconds. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int painted, stay = 1;

static LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT r;
        GetClientRect(hwnd, &r);
        FillRect(dc, &r, GetSysColorBrush(COLOR_HIGHLIGHT));
        TextOutA(dc, 10, 10, "i386 witness", 12);
        EndPaint(hwnd, &ps);
        painted++;
        return 0;
    }
    if (msg == WM_TIMER) { DestroyWindow(hwnd); return 0; }
    if (msg == WM_DESTROY) { PostQuitMessage(44); return 0; }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int main(int argc, char **argv)
{
    WNDCLASSA wc = {0};
    MSG msg;
    if (argc > 2 && !strcmp(argv[1], "stay")) stay = atoi(argv[2]);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "w81";
    if (!RegisterClassA(&wc)) { printf("window: RegisterClass failed %lu\n", GetLastError()); return 1; }
    HWND hwnd = CreateWindowA("w81", "i386 witness", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 320, 200,
                              NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) { printf("window: CreateWindow failed %lu\n", GetLastError()); return 2; }
    printf("window: created, pointer %d bytes\n", (int)sizeof(void *));
    UpdateWindow(hwnd);
    SetTimer(hwnd, 1, stay * 1000, NULL);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) DispatchMessageA(&msg);
    printf("window: painted %d, quit %d\n", painted > 0, (int)msg.wParam);
    return (int)msg.wParam;
}
