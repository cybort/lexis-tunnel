import { Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Monitor, Smartphone, Terminal } from "lucide-react";

type FileInfo = { file: string; bytes: number; sha256: string };
type Manifest = { version: string; files: Record<string, FileInfo> };

const CARDS = [
  {
    id: "windows",
    title: "Windows",
    icon: Monitor,
    resident: "登录任务常驻，失败会重试",
    listen: "固定端口。portproxy 只绑回环。Wintun 是设计中的全局路径，包里没有官方驱动，默认不接管。WinDivert 只有源码",
    process: "按进程名接入或绕行",
  },
  {
    id: "linux",
    title: "Linux",
    icon: Terminal,
    resident: "systemd 用户服务，断了自己拉起",
    listen: "固定端口。redirect（TCP REDIRECT + UDP TPROXY）/ tproxy 读原始目的，缺 TPROXY 时拒绝系统接管，虚拟网卡要 root。公网 IPv6 默认在 redirect、tproxy、虚拟网卡下都不可达，应用回落 IPv4；IPv6 不经隧道",
    process: "从 /proc 认出程序名",
  },
  {
    id: "android",
    title: "Android",
    icon: Smartphone,
    resident: "Termux 后台，Termux:Boot 开机拉起",
    listen: "固定端口。系统 VPN 只有未签名的测试源码，Termux 不能弹出系统同意。默认不捕获外部常驻进程，排除名单不是 protect()",
    process: "程序规则写在配置里，认不到进程时不乱改动作",
  },
] as const;

function sizeLabel(bytes: number) {
  if (!bytes) return "";
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function DownloadPage() {
  const [manifest, setManifest] = useState<Manifest | null>(null);

  useEffect(() => {
    let live = true;
    fetch("/downloads/manifest.json")
      .then((res) => res.json())
      .then((data: Manifest) => {
        if (live) setManifest(data);
      })
      .catch(() => {
        if (live) setManifest(null);
      });
    return () => {
      live = false;
    };
  }, []);

  return (
    <div className="min-h-screen">
      <header className="border-b border-line">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4">
          <div className="flex items-center gap-3">
            <span className="relative inline-flex h-8 w-8 items-center justify-center" aria-hidden="true">
              <span className="absolute inset-x-1 top-1 h-1.5 bg-sage" />
              <span className="absolute inset-x-1 bottom-1 h-1.5 bg-sage" />
              <span className="h-1.5 w-1.5 bg-ember" />
            </span>
            <div>
              <h1 className="text-xl font-bold tracking-wide">词隙</h1>
              <p className="text-sm text-mist">下载客户端</p>
            </div>
          </div>
          <Link to="/" className="inline-flex min-h-11 items-center text-sm text-sage">
            返回控制台
          </Link>
        </div>
      </header>
      <main className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-5">
        <section className="rounded-md border border-line bg-panel p-4">
          <p className="font-mono text-xs text-sage">LEXIS {manifest?.version ?? "4.1.1"}</p>
          <h2 className="mt-2 text-2xl font-bold">三个系统，同一份配置</h2>
          <p className="mt-2 max-w-2xl text-sm text-mist">
            安装包是 4.1.1，默认 bb-k-v4s，和这页演示是同一套帧。和 4.0 的 bb-k-v4 不互通，混用在问候阶段就失败关闭，关掉检查也没用。要和 4.0 互通，两端都显式选 bb-k-v4。要和仍跑 3.0.x 的一端互通，这一端要再选 rans-v3 并关闭 frame.dteCheck，只改词编码不够。两端都是 4.1 时仍建议开着检查。TLS 和 WebSocket 只做外层。安装包不带 TLS 私钥。长期密钥是 X25519，旧的 P-256 身份对不上。握手口令两端相同，至少 128 比特，可以用常驻进程的 --gen-token 生成。半开按网段计，默认全局 512、连接上限 1024。三种系统接管都只送 IPv4，公网 IPv6 默认不可达，虚拟网卡仍丢掉 IPv6。Linux 上会尝试把本机 53 端口接到自带的 DNS 服务，装不齐就整段回滚。未确认的段会按超时重发，乱序可以留多段。没有在这台机器上证明虚拟网卡或透明代理已经接住流量。Windows 的 portproxy 只绑回环。Wintun 已接到启动路径，但包里没有官方驱动，三个开关默认关，缺校验就拒绝就绪。WinDivert 仍只有源码。Android 的 VpnService 是未签名测试源码，Termux 不能弹出系统同意。中继和出口都要逐个节点打开。需要 Node.js 22。
          </p>
        </section>
        <div className="grid gap-3 lg:grid-cols-3">
          {CARDS.map((card) => {
            const info = manifest?.files[card.id];
            const Icon = card.icon;
            return (
              <article key={card.id} className="flex flex-col rounded-md border border-line bg-panel p-4">
                <div className="flex items-center gap-2">
                  <Icon className="size-5 text-sage" aria-hidden="true" />
                  <h3 className="text-lg font-medium">{card.title}</h3>
                </div>
                <ul className="mt-3 flex flex-1 flex-col gap-2 text-sm text-mist">
                  <li>{card.resident}</li>
                  <li>{card.listen}</li>
                  <li>{card.process}</li>
                </ul>
                <p className="mt-4 font-mono text-xs text-mist">
                  {info ? `${sizeLabel(info.bytes)} · ${info.sha256.slice(0, 12)}` : "正在读取包信息"}
                </p>
                <a
                  className="mt-3 inline-flex min-h-11 items-center justify-center rounded-sm bg-sage px-4 text-sm font-medium text-ink"
                  href={info ? `/downloads/${info.file}` : `/downloads/lexis-${card.id}.zip`}
                  download
                >
                  下载 {card.title}
                </a>
              </article>
            );
          })}
        </div>
        <section className="rounded-md border border-line bg-panel p-4 text-sm text-mist">
          <p>路由能读 Clash 的逗号规则和 sing-box 的 route.rules。geosite、geoip 内置一份小样，完整库用文本 URL。</p>
          <p className="mt-2">
            先在控制台改好档案。
            <a href="/?tab=config" className="ml-2 text-sage">
              打开配置
            </a>
          </p>
        </section>
      </main>
    </div>
  );
}
