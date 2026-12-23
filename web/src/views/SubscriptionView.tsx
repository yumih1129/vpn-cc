import { useEffect, useRef, useState } from 'react'
import {
  BookOpen,
  Download,
  Globe2,
  Link2,
  RefreshCw,
  RotateCcw,
  Save,
  Settings2,
  ShieldCheck,
  Wifi,
} from 'lucide-react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { useAction } from '@/hooks/use-action'
import { api } from '@/lib/api'
import { formatTime } from '@/lib/format'
import type { ViewProps } from './types'
type SubscriptionViewProps = ViewProps & {
  onDirtyChange?: (dirty: boolean) => void
}

export function SubscriptionView({
  data,
  connected,
  refresh,
  onDirtyChange,
}: SubscriptionViewProps) {
  const { config, status } = data
  const { busy, run } = useAction(connected, refresh)
  const [url, setUrl] = useState(config.subscriptionUrl)
  const [rulesText, setRulesText] = useState(config.rules.join('\n'))
  const [dnsEnabled, setDnsEnabled] = useState(config.dns.enabled)
  const [domestic, setDomestic] = useState(config.dns.domestic.join('\n'))
  const [foreign, setForeign] = useState(config.dns.foreign.join('\n'))
  const [confirmReset, setConfirmReset] = useState(false)
  const editing = useRef({ url: false, rules: false, dns: false, domestic: false, foreign: false })

  const rulesSignature = config.rules.join('\n')
  const domesticSignature = config.dns.domestic.join('\n')
  const foreignSignature = config.dns.foreign.join('\n')

  useEffect(() => {
    if (!editing.current.url) setUrl(config.subscriptionUrl)
  }, [config.subscriptionUrl])
  useEffect(() => {
    if (!editing.current.rules) setRulesText(rulesSignature)
  }, [rulesSignature])
  useEffect(() => {
    if (!editing.current.dns) setDnsEnabled(config.dns.enabled)
    if (!editing.current.domestic) setDomestic(domesticSignature)
    if (!editing.current.foreign) setForeign(foreignSignature)
  }, [config.dns.enabled, domesticSignature, foreignSignature])

  const xrayOptions = Array.from(
    new Set([1, 3, 5, 10, 15, 30, 60, config.xrayConnMinutes]),
  ).sort((a, b) => a - b)

  const parseLines = (text: string) =>
    text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)

  const parseServerList = (text: string) =>
    text
      .split(/[\r\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean)

  const saveRules = async () => {
    const rules = parseLines(rulesText)
    const result = await run('rules-save', () => api.saveRules(rules))
    if (result) {
      const normalized = Array.isArray(result.rules)
        ? result.rules.join('\n')
        : rules.join('\n')
      setRulesText(normalized)
      editing.current.rules = false
    }
  }

  const resetRules = async () => {
    const result = await run('rules-reset', () => api.resetRules())
    if (result) {
      if (Array.isArray(result.rules)) setRulesText(result.rules.join('\n'))
      editing.current.rules = false
    }
    setConfirmReset(false)
  }

  const saveDns = async () => {
    const result = await run('dns-save', () =>
      api.patchConfig({
        dns: {
          enabled: dnsEnabled,
          domestic: parseServerList(domestic),
          foreign: parseServerList(foreign),
        },
      }),
    )
    if (result) {
      const dns = result.config?.dns
      if (dns) {
        setDnsEnabled(dns.enabled)
        setDomestic(dns.domestic.join('\n'))
        setForeign(dns.foreign.join('\n'))
      }
      editing.current.dns = false
      editing.current.domestic = false
      editing.current.foreign = false
    }
  }

  const rulesDirty = parseLines(rulesText).join('\n') !== rulesSignature
  const urlDirty = url !== config.subscriptionUrl
  const dnsDirty =
    dnsEnabled !== config.dns.enabled ||
    parseServerList(domestic).join('\n') !== domesticSignature ||
    parseServerList(foreign).join('\n') !== foreignSignature
  const dirty = urlDirty || rulesDirty || dnsDirty

  useEffect(() => {
    if (!urlDirty) editing.current.url = false
  }, [urlDirty])
  useEffect(() => {
    if (!rulesDirty) editing.current.rules = false
  }, [rulesDirty])
  useEffect(() => {
    if (dnsEnabled === config.dns.enabled) editing.current.dns = false
  }, [dnsEnabled, config.dns.enabled])
  useEffect(() => {
    if (parseServerList(domestic).join('\n') === domesticSignature) {
      editing.current.domestic = false
    }
  }, [domestic, domesticSignature])
  useEffect(() => {
    if (parseServerList(foreign).join('\n') === foreignSignature) {
      editing.current.foreign = false
    }
  }, [foreign, foreignSignature])
  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange])

  return (
    <div className="space-y-6">
      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <Link2 className="h-4 w-4 text-primary" /> 订阅地址
            </CardTitle>
            <CardDescription>
              导入或刷新订阅，自动解析节点并重启核心生效
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                value={url}
                onChange={(event) => {
                  setUrl(event.target.value)
                  editing.current.url = true
                }}
                placeholder="https://example.com/subscription"
                className="font-mono text-xs"
                disabled={busy === 'import' || busy === 'refresh'}
              />
              <Button
                size="sm"
                className="shrink-0"
                disabled={busy !== null || url.trim().length === 0}
                onClick={() =>
                  void (async () => {
                    const result = await run('import', () => api.importSubscription(url.trim()))
                    if (result) {
                      setUrl(url.trim())
                      editing.current.url = false
                    }
                  })()
                }
              >
                <Download className="h-3.5 w-3.5" />
                {busy === 'import' ? '导入中…' : '导入订阅'}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="shrink-0"
                disabled={busy !== null || !status.subscription.configured}
                onClick={() => void run('refresh', () => api.refreshSubscription())}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {busy === 'refresh' ? '刷新中…' : '刷新订阅'}
              </Button>
            </div>
            <div className="grid gap-2 rounded-xl border border-border/60 bg-background/30 p-3 text-xs sm:grid-cols-2">
              <div>
                <span className="text-muted-foreground">来源：</span>
                <span className="font-medium">{status.subscription.origin ?? '尚未配置'}</span>
              </div>
              <div>
                <span className="text-muted-foreground">更新时间：</span>
                <span className="font-medium">{formatTime(status.subscription.updatedAt)}</span>
              </div>
              <div>
                <span className="text-muted-foreground">节点数量：</span>
                <span className="font-medium">{status.subscription.nodes}</span>
              </div>
              <div>
                <span className="text-muted-foreground">跳过节点：</span>
                <span className="font-medium">{status.subscription.skipped.length}</span>
              </div>
            </div>
            {status.subscription.skipped.length > 0 && (
              <div className="scrollbar-thin max-h-28 space-y-1 overflow-auto rounded-xl border border-border/60 bg-background/30 p-2 text-xs">
                {status.subscription.skipped.slice(0, 10).map((item) => (
                  <div key={`${item.index}-${item.reason}`} className="flex gap-2">
                    <Badge variant="muted" className="shrink-0">
                      第 {item.index} 条
                    </Badge>
                    <span className="text-muted-foreground">{item.reason}</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <Globe2 className="h-4 w-4 text-primary" /> 代理模式与刷新
            </CardTitle>
            <CardDescription>与 TUI / CLI 共用同一份 settings.json</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label>代理模式</Label>
              <div className="segmented-track grid-cols-2">
                {[
                  {
                    value: 'global',
                    label: '全局代理',
                    desc: '所有流量走当前节点',
                  },
                  {
                    value: 'rule',
                    label: '规则代理',
                    desc: '按分流规则匹配 DIRECT / PROXY',
                  },
                ].map((mode) => (
                  <button
                    key={mode.value}
                    type="button"
                    disabled={busy !== null || config.proxyMode === mode.value}
                    onClick={() =>
                      void run(`mode-${mode.value}`, () =>
                        api.patchConfig({ proxyMode: mode.value }),
                      )
                    }
                    className={`segmented-item ${
                      config.proxyMode === mode.value ? 'segmented-item-active' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span>{mode.label}</span>
                      {config.proxyMode === mode.value && (
                        <span className="h-1.5 w-1.5 rounded-full bg-primary" />
                      )}
                    </div>
                    <div className="mt-1 text-[11px] font-normal leading-snug text-muted-foreground">
                      {mode.desc}
                    </div>
                  </button>
                ))}
              </div>
            </div>
            <Separator />
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>测速刷新周期</Label>
                <Select
                  value={String(config.refreshMinutes)}
                  onValueChange={(value) =>
                    void run('refresh-minutes', () =>
                      api.patchConfig({ refreshMinutes: Number(value) }),
                    )
                  }
                >
                  <SelectTrigger disabled={busy !== null}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {config.refreshMinuteOptions.map((minutes) => (
                      <SelectItem key={minutes} value={String(minutes)}>
                        {minutes} 分钟
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>Xray 连接保留</Label>
                <Select
                  value={String(config.xrayConnMinutes)}
                  onValueChange={(value) =>
                    void run('xray-minutes', () =>
                      api.patchConfig({ xrayConnMinutes: Number(value) }),
                    )
                  }
                >
                  <SelectTrigger disabled={busy !== null}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {xrayOptions.map((minutes) => (
                      <SelectItem key={minutes} value={String(minutes)}>
                        {minutes} 分钟
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <p className="text-xs text-muted-foreground">
              Xray 无连接控制接口，连接列表来自访问日志，仅保留最近 N 分钟。
            </p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <BookOpen className="h-4 w-4 text-primary" /> 分流规则
              </CardTitle>
              <CardDescription>
                每行一条规则，最多 128 条；保存后立即写入设置并应用到运行中的核心
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {rulesDirty && <Badge variant="warning">有未保存修改</Badge>}
              <Badge variant="muted">{parseLines(rulesText).length} 条</Badge>
              <Button
                size="sm"
                disabled={busy !== null || !rulesDirty}
                onClick={() => void saveRules()}
              >
                <Save className="h-3.5 w-3.5" />
                {busy === 'rules-save' ? '保存中…' : '保存规则'}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() => setConfirmReset(true)}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {busy === 'rules-reset' ? '重置中…' : '重置默认'}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Textarea
            value={rulesText}
            onChange={(event) => {
              setRulesText(event.target.value)
              editing.current.rules = true
            }}
            disabled={busy === 'rules-save' || busy === 'rules-reset'}
            className="scrollbar-thin min-h-[340px] font-mono text-[12px] leading-relaxed"
            spellCheck={false}
          />
          <div className="mt-2 flex flex-wrap gap-1.5">
            <Badge variant={status.geo.geosite ? 'success' : 'warning'}>
              GEOSITE {status.geo.geosite ? '就绪' : '缺失'}
            </Badge>
            <Badge variant={status.geo.mmdb ? 'success' : 'warning'}>
              Country.mmdb {status.geo.mmdb ? '就绪' : '缺失'}
            </Badge>
            <Badge variant={(status.geo.geoip ?? false) ? 'success' : 'warning'}>
              geoip.dat {status.geo.geoip ? '就绪' : '缺失'}
            </Badge>
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            可用策略：DIRECT / REJECT / PROXY；默认包含私网直连、GEOIP CN 直连与兜底代理。
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Settings2 className="h-4 w-4 text-primary" /> 高级设置
          </CardTitle>
          <CardDescription>以下配置保存后均需重启核心生效</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-5 lg:grid-cols-2">
          <div className="space-y-3">
            <div className="flex items-center justify-between rounded-xl border border-border/60 bg-background/30 px-3 py-2.5">
              <div>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Wifi className="h-4 w-4" /> 局域网共享
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  允许同网设备通过本机端口访问代理，重启核心后生效
                </div>
              </div>
              <Switch
                checked={config.lanShare}
                disabled={busy !== null}
                onCheckedChange={(checked) =>
                  void run('lan-share', () => api.patchConfig({ lanShare: checked }))
                }
              />
            </div>
            {config.lanShare && (
              <div className="rounded-xl border border-border/60 bg-background/30 p-3 text-xs text-muted-foreground">
                <div>
                  本机地址：
                  <span className="font-mono text-foreground">
                    {status.lan.addresses.join(', ') || '—'}
                  </span>
                </div>
                <div className="mt-1 flex items-center gap-2">
                  防火墙：
                  <Badge
                    variant={
                      status.lan.firewall === 'allowed'
                        ? 'success'
                        : status.lan.firewall === 'blocked'
                          ? 'danger'
                          : 'muted'
                    }
                  >
                    {status.lan.firewallLabel}
                  </Badge>
                </div>
              </div>
            )}
            <div className="flex items-center justify-between rounded-xl border border-border/60 bg-background/30 px-3 py-2.5">
              <div>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <ShieldCheck className="h-4 w-4" /> 广告拦截
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  追加广告规则 GEOSITE,category-ads-all,REJECT
                </div>
              </div>
              <Switch
                checked={config.blockAds}
                disabled={busy !== null}
                onCheckedChange={(checked) =>
                  void run('block-ads', () => api.patchConfig({ blockAds: checked }))
                }
              />
            </div>
            <div className="flex items-center justify-between rounded-xl border border-border/60 bg-background/30 px-3 py-2.5">
              <div>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Globe2 className="h-4 w-4" /> IPv6 支持
                </div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  允许核心解析并连接 IPv6 地址
                </div>
              </div>
              <Switch
                checked={config.ipv6}
                disabled={busy !== null}
                onCheckedChange={(checked) =>
                  void run('ipv6', () => api.patchConfig({ ipv6: checked }))
                }
              />
            </div>
          </div>
          <div className="space-y-3 rounded-xl border border-border/60 bg-background/30 p-3">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-sm font-medium">DNS 设置</div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  每行或逗号分隔一个上游地址
                </div>
              </div>
              <Switch
                checked={dnsEnabled}
                disabled={busy !== null}
                onCheckedChange={(checked) => {
                  setDnsEnabled(checked)
                  editing.current.dns = true
                }}
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>国内 DNS</Label>
                <Textarea
                  value={domestic}
                  onChange={(event) => {
                    setDomestic(event.target.value)
                    editing.current.domestic = true
                  }}
                  disabled={!dnsEnabled || busy === 'dns-save'}
                  className="min-h-[96px] font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <Label>国外 DNS</Label>
                <Textarea
                  value={foreign}
                  onChange={(event) => {
                    setForeign(event.target.value)
                    editing.current.foreign = true
                  }}
                  disabled={!dnsEnabled || busy === 'dns-save'}
                  className="min-h-[96px] font-mono text-xs"
                />
              </div>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={busy !== null}
              onClick={() => void saveDns()}
            >
              <Save className="h-3.5 w-3.5" />
              {busy === 'dns-save' ? '保存中…' : '保存 DNS'}
            </Button>
          </div>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="重置分流规则？"
        description="当前规则将被替换为内置的 20 条默认规则，此操作不可撤销。"
        confirmLabel="重置为默认"
        destructive
        busy={busy === 'rules-reset'}
        onConfirm={() => void resetRules()}
      />
    </div>
  )
}
