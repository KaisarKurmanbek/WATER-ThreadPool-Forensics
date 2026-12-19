#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace {

struct ObjectContext {
  char marker[32];
  char object_type[16];
  std::uint32_t process_id;
  std::uint32_t reserved;
};

constexpr wchar_t kStopEventName[] =
    L"Global\\ThreadPoolInspectorObjectsFixtureStop";

VOID CALLBACK WorkCallback(PTP_CALLBACK_INSTANCE, PVOID, PTP_WORK) {}
VOID CALLBACK TimerCallback(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) {}
VOID CALLBACK WaitCallback(PTP_CALLBACK_INSTANCE, PVOID, PTP_WAIT,
                           TP_WAIT_RESULT) {}
VOID CALLBACK IoCallback(PTP_CALLBACK_INSTANCE, PVOID, PVOID,
                         ULONG, ULONG_PTR, PTP_IO) {}

BOOL WINAPI ConsoleHandler(DWORD signal) {
  if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT ||
      signal == CTRL_CLOSE_EVENT) {
    if (HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, kStopEventName)) {
      SetEvent(event);
      CloseHandle(event);
    }
    return TRUE;
  }
  return FALSE;
}

void InitializeContext(ObjectContext* context, const char* type,
                       const char* marker) {
  std::memset(context, 0, sizeof(*context));
  strncpy_s(context->marker, sizeof(context->marker), marker, _TRUNCATE);
  strncpy_s(context->object_type, sizeof(context->object_type), type, _TRUNCATE);
  context->process_id = GetCurrentProcessId();
}

void PrintNeedleOffsets(const char* name, std::uintptr_t base, void* callback,
                        ObjectContext* context, std::size_t size) {
  for (std::size_t offset = 0; offset < size; offset += sizeof(void*)) {
    const auto value = *reinterpret_cast<void**>(base + offset);
    if (value == callback) {
      std::printf("%s.user_callback_offset=0x%zx\n", name, offset);
    }
    if (value == context) {
      std::printf("%s.user_context_offset=0x%zx\n", name, offset);
    }
  }
}

void PrintObject(const char* name, void* object, void* callback,
                 ObjectContext* context) {
  const auto base = reinterpret_cast<std::uintptr_t>(object);
  const auto read_pointer = [base](std::size_t offset) {
    return *reinterpret_cast<void**>(base + offset);
  };
  std::printf("%s.object=%p\n", name, object);
  std::printf("%s.vfuncs=%p\n", name, read_pointer(0x08));
  std::printf("%s.callback=%p\n", name, callback);
  std::printf("%s.stored_callback=%p\n", name, read_pointer(0x50));
  std::printf("%s.context=%p\n", name, context);
  std::printf("%s.stored_context=%p\n", name, read_pointer(0x58));
  std::printf("%s.stored_pool=%p\n", name, read_pointer(0x90));
  std::printf("%s.pool_links=%p\n", name,
              reinterpret_cast<void*>(base + 0x98));
  PrintNeedleOffsets(name, base, callback, context, 0x180);
  if (std::strcmp(name, "io") == 0) {
    const auto indirect =
        reinterpret_cast<std::uintptr_t>(read_pointer(0x58));
    std::printf("io.indirect=%p\n", reinterpret_cast<void*>(indirect));
    PrintNeedleOffsets("io.indirect", indirect, callback, context, 0x200);
  }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  const bool private_rwx_callbacks =
      argc >= 2 && _wcsicmp(argv[1], L"rwx") == 0;
  const char* marker = private_rwx_callbacks ? "TP-OBJECTS-RWX-V1"
                                             : "TP-OBJECTS-FIXTURE-V1";
  std::array<wchar_t, MAX_PATH> temp_directory{};
  std::array<wchar_t, MAX_PATH> temp_file_path{};
  const DWORD temp_directory_length = GetTempPathW(
      static_cast<DWORD>(temp_directory.size()), temp_directory.data());
  if (temp_directory_length == 0) {
    std::fprintf(stderr, "GetTempPathW failed: %lu\n", GetLastError());
    return 1;
  }
  if (temp_directory_length >=
      static_cast<DWORD>(temp_directory.size())) {
    std::fprintf(stderr, "Temporary directory path exceeds fixture buffer\n");
    return 1;
  }
  if (GetTempFileNameW(temp_directory.data(), L"TPI", 0,
                       temp_file_path.data()) == 0) {
    std::fprintf(stderr, "GetTempFileNameW failed: %lu\n", GetLastError());
    return 1;
  }
  HANDLE stop_event = CreateEventW(nullptr, TRUE, FALSE, kStopEventName);
  HANDLE wait_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE file = CreateFileW(
      temp_file_path.data(),
      GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
      CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OVERLAPPED, nullptr);
  if (!stop_event || !wait_event || file == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    if (file != INVALID_HANDLE_VALUE) {
      CloseHandle(file);
    }
    if (wait_event) {
      CloseHandle(wait_event);
    }
    if (stop_event) {
      CloseHandle(stop_event);
    }
    DeleteFileW(temp_file_path.data());
    std::fprintf(stderr, "Fixture handle setup failed: %lu\n", error);
    return 1;
  }
  ResetEvent(stop_event);
  SetConsoleCtrlHandler(ConsoleHandler, TRUE);

  void* private_rwx = nullptr;
  if (private_rwx_callbacks) {
    private_rwx = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE,
                               PAGE_EXECUTE_READWRITE);
    if (!private_rwx) {
      std::fprintf(stderr, "VirtualAlloc failed: %lu\n", GetLastError());
      return 1;
    }
    *static_cast<unsigned char*>(private_rwx) = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), private_rwx, 1);
  }

  PTP_POOL pool = CreateThreadpool(nullptr);
  if (!pool) {
    std::fprintf(stderr, "CreateThreadpool failed: %lu\n", GetLastError());
    return 1;
  }
  SetThreadpoolThreadMaximum(pool, 2);
  if (!SetThreadpoolThreadMinimum(pool, 1)) {
    std::fprintf(stderr, "SetThreadpoolThreadMinimum failed: %lu\n",
                 GetLastError());
    return 1;
  }

  TP_CALLBACK_ENVIRON environment;
  InitializeThreadpoolEnvironment(&environment);
  SetThreadpoolCallbackPool(&environment, pool);

  std::array<ObjectContext, 4> contexts{};
  InitializeContext(&contexts[0], "work", marker);
  InitializeContext(&contexts[1], "timer", marker);
  InitializeContext(&contexts[2], "wait", marker);
  InitializeContext(&contexts[3], "io", marker);

  const auto work_callback =
      private_rwx_callbacks
          ? reinterpret_cast<PTP_WORK_CALLBACK>(private_rwx)
          : static_cast<PTP_WORK_CALLBACK>(&WorkCallback);
  const auto timer_callback =
      private_rwx_callbacks
          ? reinterpret_cast<PTP_TIMER_CALLBACK>(private_rwx)
          : static_cast<PTP_TIMER_CALLBACK>(&TimerCallback);
  const auto wait_callback =
      private_rwx_callbacks
          ? reinterpret_cast<PTP_WAIT_CALLBACK>(private_rwx)
          : static_cast<PTP_WAIT_CALLBACK>(&WaitCallback);
  const auto io_callback =
      private_rwx_callbacks
          ? reinterpret_cast<PTP_WIN32_IO_CALLBACK>(private_rwx)
          : static_cast<PTP_WIN32_IO_CALLBACK>(&IoCallback);

  PTP_WORK work =
      CreateThreadpoolWork(work_callback, &contexts[0], &environment);
  PTP_TIMER timer =
      CreateThreadpoolTimer(timer_callback, &contexts[1], &environment);
  PTP_WAIT wait =
      CreateThreadpoolWait(wait_callback, &contexts[2], &environment);
  PTP_IO io =
      CreateThreadpoolIo(file, io_callback, &contexts[3], &environment);
  if (!work || !timer || !wait || !io) {
    std::fprintf(stderr, "Thread Pool object creation failed: %lu\n",
                 GetLastError());
    return 1;
  }

  constexpr std::int64_t kRelativeHour = -3600LL * 10'000'000LL;
  ULARGE_INTEGER timer_bits{};
  timer_bits.QuadPart = static_cast<ULONGLONG>(kRelativeHour);
  FILETIME timer_due{timer_bits.LowPart, timer_bits.HighPart};
  SetThreadpoolTimer(timer, &timer_due, 0, 0);
  SetThreadpoolWait(wait, wait_event, nullptr);

  std::printf("ThreadPool Inspector object inventory fixture is running.\n");
  std::printf("marker=%s\n", marker);
  std::printf("mode=%s\n", private_rwx_callbacks ? "private-rwx" : "benign");
  std::printf("pid=%lu\n", static_cast<unsigned long>(GetCurrentProcessId()));
  std::printf("pool=%p\n", pool);
  std::printf("pool_object_list=%p\n",
              reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(pool) +
                                      0x50));
  PrintObject("work", work, reinterpret_cast<void*>(work_callback), &contexts[0]);
  PrintObject("timer", timer, reinterpret_cast<void*>(timer_callback),
              &contexts[1]);
  PrintObject("wait", wait, reinterpret_cast<void*>(wait_callback), &contexts[2]);
  PrintObject("io", io, reinterpret_cast<void*>(io_callback), &contexts[3]);
  if (private_rwx_callbacks) {
    std::printf("callback_allocation=MEM_PRIVATE,PAGE_EXECUTE_READWRITE\n");
  }
  std::printf("wait.handle=%p\n",
              *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(wait) +
                                        0x168));
  std::printf("wait.packet=%p\n",
              *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(wait) +
                                        0x170));
  std::printf("io.file=%p\n",
              *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(io) +
                                        0x110));
  std::printf("stop_event=Global\\ThreadPoolInspectorObjectsFixtureStop\n");
  std::fflush(stdout);

  WaitForSingleObject(stop_event, INFINITE);

  SetThreadpoolWait(wait, nullptr, nullptr);
  WaitForThreadpoolWaitCallbacks(wait, TRUE);
  CloseThreadpoolWait(wait);
  SetThreadpoolTimer(timer, nullptr, 0, 0);
  WaitForThreadpoolTimerCallbacks(timer, TRUE);
  CloseThreadpoolTimer(timer);
  CloseThreadpoolIo(io);
  CloseThreadpoolWork(work);
  DestroyThreadpoolEnvironment(&environment);
  CloseThreadpool(pool);
  CloseHandle(file);
  CloseHandle(wait_event);
  CloseHandle(stop_event);
  if (private_rwx) {
    VirtualFree(private_rwx, 0, MEM_RELEASE);
  }
  if (!DeleteFileW(temp_file_path.data())) {
    std::fprintf(stderr, "Fixture temporary file cleanup failed: %lu\n",
                 GetLastError());
    return 1;
  }
  std::puts("Fixture stopped cleanly.");
  return 0;
}
