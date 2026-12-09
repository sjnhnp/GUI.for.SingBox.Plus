import { parse } from 'yaml'

import { ReadFile, WriteFile } from '@/bridge'
import { CoreConfigFilePath } from '@/constant/kernel'
import { Branch } from '@/enums/app'
import {
  DnsServer,
  Inbound,
  Outbound,
  RuleAction,
  RulesetType,
  RuleType,
  Strategy,
} from '@/enums/kernel'
import {
  useAppSettingsStore,
  usePluginsStore,
  useRulesetsStore,
  useSubscribesStore,
} from '@/stores'
import { deepAssign, deepClone, APP_TITLE, buildSmartRegExp, getAcceleratedUrl, createTextMatcher } from '@/utils'

const _generateRule = (
  rule: App.Rule | App.DnsRule,
  rule_set: App.ProfileRuleSet[],
  inbounds: App.Inbound[],
) => {
  const getInbound = (id: string) => inbounds.find((v) => v.id === id)?.tag || id
  const getRuleset = (id: string) => rule_set.find((v) => v.id === id)?.tag || id

  const { type, payload, invert, action } = rule as any
  const res: any = {}

  if (invert) res.invert = true
  if (action && (action !== RuleAction.Route || (rule as any)._isDns)) {
    res.action = action
  }

  if (type === RuleType.Logical) {
    res.type = 'logical'
    if ((rule as any).mode) res.mode = (rule as any).mode
    if ((rule as any).rules) {
      res.rules = (rule as any).rules.map((r: any) => _generateRule(r, rule_set, inbounds))
    }
  } else if (type === RuleType.Inline) {
    if (payload) {
      try {
        deepAssign(res, JSON.parse(payload))
      } catch (e) {
        console.error('Failed to parse inline rule payload:', payload)
      }
    }
  } else if (type === RuleType.RuleSet) {
    res[type] = String(payload)
      .split(',')
      .map((id) => getRuleset(id))
  } else if (type === RuleType.Inbound) {
    res[type] = String(payload)
      .split(',')
      .map((id) => getInbound(id))
  } else if (
    [RuleType.IpIsPrivate, RuleType.IpAcceptAny, RuleType.QueryDnssec].includes(type as any)
  ) {
    res[type] = payload === 'true' || payload === true
  } else if (type === RuleType.IpVersion) {
    res[type] = Number(payload)
  } else if (type === RuleType.ClashMode) {
    res[type] = payload
  } else if (type) {
    const vals = String(payload)
      .split(',')
      .map((val) => {
        if ([RuleType.Port, RuleType.SourcePort].includes(type as any)) {
          return Number(val)
        }
        if (rule.type === RuleType.QueryType && /^\d+$/.test(val.trim())) {
          return Number(val)
        }
        return val
      })
    res[type] = vals
  }

  return res
}

const generateExperimental = (experimental: App.Experimental, outbounds: App.Outbound[]) => {
  const getOutbound = (id: string) => outbounds.find((v) => v.id === id)?.tag || id
  return {
    clash_api: {
      ...experimental.clash_api,
      external_ui_download_detour: getOutbound(experimental.clash_api.external_ui_download_detour),
    },
    cache_file: experimental.cache_file,
  }
}

const generateHttpClients = (route: App.Route, outbounds: App.Outbound[]) => {
  const getOutbound = (id: string) => outbounds.find((v) => v.id === id)
  const defaultOutbound = getOutbound(route.default_http_client)

  const selected = Array.from(
    new Map(
      [defaultOutbound, ...route.rule_set.map((ruleset) => getOutbound(ruleset.http_client))]
        .filter((outbound): outbound is App.Outbound => !!outbound)
        .map((outbound) => [outbound.tag, outbound]),
    ).values(),
  )

  const httpClients = selected.map((outbound) => ({
    tag: outbound.tag,
    ...(outbound.type === Outbound.Direct ? {} : { detour: outbound.tag }),
  }))

  if (!defaultOutbound) {
    let defaultTag = 'default'
    while (selected.some((outbound) => outbound.tag === defaultTag)) {
      defaultTag = `_${defaultTag}`
    }
    httpClients.unshift({ tag: defaultTag })
  }

  return httpClients
}

const generateInbounds = (inbounds: App.Inbound[]) => {
  return inbounds.flatMap((inbound) => {
    if (!inbound.enable) return []
    if (inbound.type !== Inbound.Tun && inbound.type !== Inbound.Direct) {
      const users = inbound[inbound.type]!.users.map((user) => {
        const [username, ...passwordParts] = user.split(':')
        return { username, password: passwordParts.join(':') }
      })
      return {
        type: inbound.type,
        tag: inbound.tag,
        ...inbound[inbound.type]!.listen,
        users: users.length > 0 ? users : undefined,
      }
    }
    if (inbound.type === Inbound.Direct) {
      return {
        type: inbound.type,
        tag: inbound.tag,
        ...inbound[inbound.type]!.listen,
        network: inbound.direct!.network || undefined,
      }
    }
    if (inbound.type === Inbound.Tun) {
      const tun = (inbound.tun || inbound) as any
      return {
        type: inbound.type,
        tag: inbound.tag,
        ...tun,
        route_address: tun.route_address?.length ? tun.route_address : undefined,
        route_exclude_address: tun.route_exclude_address?.length
          ? tun.route_exclude_address
          : undefined,
        // sing-box 1.14.0+
        dns_mode: inbound.tun!.dns_mode || undefined,
      }
    }
  })
}

const cleanOutbound = (outbound: any) => {
  const {
    id,
    include,
    exclude,
    icon,
    hidden,
    subscription,
    enable,
    last_status,
    outbounds,
    ..._outbound
  } = outbound
  if (outbounds) {
    _outbound.outbounds = outbounds
  }
  return _outbound
}

const generateOutbounds = async (outbounds: App.Outbound[]) => {
  const result: Recordable[] = []
  const SubscriptionCache: Recordable<any[]> = {}
  const proxiesMap = new Map<string, any>()
  const builtInProxiesMap = new Map<string, string>()

  const subscribesStore = useSubscribesStore()

  for (const outbound of outbounds) {
    if (outbound.type === 'proxy') {
      if (outbound.config) {
        proxiesMap.set(outbound.tag, cleanOutbound({ ...outbound.config }))
      }
      continue
    }
    const _outbound = cleanOutbound({ ...outbound }) as any
    if (outbound.type === Outbound.Selector || outbound.type === Outbound.Urltest) {
      if (outbound.type === Outbound.Selector) {
        delete _outbound.url
        delete _outbound.interval
        delete _outbound.tolerance
      }
      _outbound.outbounds = []
      const isTagMatching = createTextMatcher(outbound.include, outbound.exclude)
      for (const proxy of outbound.outbounds) {
        if (proxy.type === 'Built-in') {
          const isDirect = proxy.id === 'outbound-direct'
          const isBlock = proxy.id === 'outbound-block'
          if (isDirect || isBlock) {
            builtInProxiesMap.set(isDirect ? Outbound.Direct : Outbound.Block, proxy.tag)
          }
          _outbound.outbounds.push(proxy.tag)
        } else {
          const subId = proxy.type === 'Subscription' ? proxy.id : proxy.type
          if (!SubscriptionCache[subId]) {
            const sub = subscribesStore.getSubscribeById(subId)
            if (sub) {
              const subStr = await ReadFile(sub.path)
              const parsed = parse(subStr)
              let proxies = []
              if (Array.isArray(parsed)) {
                proxies = parsed
              } else if (parsed.proxies) {
                proxies = parsed.proxies
              } else if (parsed.outbounds) {
                proxies = parsed.outbounds
              }
              SubscriptionCache[subId] = proxies
            }
          }
          if (proxy.type === 'Subscription') {
            _outbound.outbounds.push(
              ...SubscriptionCache[subId]!.map((v) => v.tag).filter((tag) => isTagMatching(tag)),
            )
            SubscriptionCache[subId]!.forEach((v) => {
              if (isTagMatching(v.tag)) {
                proxiesMap.set(v.tag, cleanOutbound({ ...v }))
              }
            })
          } else {
            const _proxy = SubscriptionCache[subId]!.find((v) => v.tag === proxy.tag)
            if (_proxy && isTagMatching(_proxy.tag)) {
              _outbound.outbounds.push(_proxy.tag)
              proxiesMap.set(_proxy.tag, cleanOutbound({ ..._proxy }))
            }
          }
        }
      }
      if (_outbound.outbounds.length === 0) {
        builtInProxiesMap.set(Outbound.Direct, Outbound.Direct)
        _outbound.outbounds.push(Outbound.Direct)
      }
    } else {
      // Non-strategy outbounds don't have these fields in sing-box schema
      delete _outbound.interrupt_exist_connections
      delete _outbound.url
      delete _outbound.interval
      delete _outbound.tolerance
    }
    result.push(_outbound)
  }

  result.push(...Array.from(proxiesMap.values()))

  const existingTags = new Set(result.map((o) => o.tag))
  for (const [type, tag] of builtInProxiesMap.entries()) {
    if (!existingTags.has(tag)) {
      result.push({ type, tag })
    }
  }

  return result
}

const generateRoute = (
  route: App.Route,
  inbounds: App.Inbound[],
  outbounds: App.Outbound[],
  dns: App.Dns,
) => {
  const getOutbound = (id: string) => outbounds.find((v) => v.id === id)?.tag || id
  const getDnsServer = (id: string) => dns.servers.find((v) => v.id === id)?.tag || id
  const isInboundEnabled = (id: string) => inbounds.find((v) => v.id === id)?.enable ?? true

  const rulesetsStore = useRulesetsStore()

  const extra: Recordable = {}
  if (!route.auto_detect_interface) {
    extra.default_interface = route.default_interface
  }
  return {
    rules: route.rules.flatMap((rule) => {
      if (rule.type === RuleType.InsertionPoint || !rule.enable) {
        return []
      }
      if (rule.type === RuleType.Inbound && !isInboundEnabled(rule.payload)) {
        return []
      }
      const extra: Recordable = _generateRule(rule, route.rule_set, inbounds)

      if (rule.action === RuleAction.Route) {
        extra.outbound = getOutbound(rule.outbound)
      } else if (rule.action === RuleAction.RouteOptions) {
        if (rule.outbound) {
          try {
            deepAssign(extra, JSON.parse(rule.outbound))
          } catch (e) {
            console.error('Failed to parse route options:', rule.outbound)
          }
        }
      } else if (rule.action === RuleAction.Reject) {
        extra.method = rule.outbound
      } else if (rule.action === RuleAction.Sniff) {
        if (rule.sniffer?.length) {
          extra.sniffer = rule.sniffer
        }
      } else if (rule.action === RuleAction.Resolve) {
        if (rule.strategy !== Strategy.Default) {
          extra.strategy = rule.strategy
        }
        extra.server = getDnsServer(rule.server)
      }
      if (rule.invert) {
        extra.invert = true
      }
      return extra
    }),
    rule_set: route.rule_set.map((ruleset) => {
      const extra: Recordable = {}
      if (ruleset.type === RuleType.Inline) {
        extra.rules = JSON.parse(ruleset.rules)
      } else if (ruleset.type === RulesetType.Local) {
        const _ruleset = rulesetsStore.getRulesetById(ruleset.path)
        extra.path = _ruleset?.path.replace('data/', '../')
        extra.format = ruleset.format
      } else if (ruleset.type === RulesetType.Remote) {
        extra.url = getAcceleratedUrl(ruleset.url)
        extra.format = ruleset.format
        extra.http_client = getOutbound(ruleset.http_client)
        if (ruleset.update_interval) {
          extra.update_interval = ruleset.update_interval
        }
      }
      return {
        tag: ruleset.tag,
        type: ruleset.type,
        ...extra,
      }
    }),
    auto_detect_interface: route.auto_detect_interface,
    find_process: route.find_process ? true : undefined,
    final: getOutbound(route.final),
    default_http_client: getOutbound(route.default_http_client),
    default_domain_resolver: {
      server: getDnsServer(route.default_domain_resolver.server),
    },
    ...extra,
  }
}

const generateDns = (
  dns: App.Dns,
  rule_set: App.ProfileRuleSet[],
  inbounds: App.Inbound[],
  outbounds: App.Outbound[],
) => {
  const getOutbound = (id: string) => outbounds.find((v) => v.id === id)?.tag || id
  const getDnsServer = (id: string) => dns.servers.find((v) => v.id === id)?.tag || id
  const getRuleTag = (id: string) => dns.rules.find((v) => v.id === id)?.tag
  const extra: Recordable = {}
  if (dns.strategy !== Strategy.Default) {
    extra.strategy = dns.strategy
  }
  if (dns.client_subnet) {
    extra.client_subnet = dns.client_subnet
  }
  return {
    servers: dns.servers.flatMap((server) => {
      const extra: Recordable = {}
      if (
        [
          DnsServer.Local,
          DnsServer.Tcp,
          DnsServer.Udp,
          DnsServer.Tls,
          DnsServer.Quic,
          DnsServer.Https,
          DnsServer.H3,
          DnsServer.Dhcp,
        ].includes(server.type as any)
      ) {
        if (server.detour) {
          const outbound = outbounds.find((v) => v.id === server.detour)
          if (outbound) {
            if (outbound.type !== Outbound.Direct) {
              extra.detour = outbound.tag
            }
          } else if (server.detour !== Outbound.Direct) {
            extra.detour = server.detour
          }
        }
        server.domain_resolver && (extra.domain_resolver = getDnsServer(server.domain_resolver))
        if (
          [
            DnsServer.Tcp,
            DnsServer.Udp,
            DnsServer.Tls,
            DnsServer.Quic,
            DnsServer.Https,
            DnsServer.H3,
          ].includes(server.type as any)
        ) {
          server.server_port && (extra.server_port = Number(server.server_port))
          extra.server = server.server
          if ([DnsServer.Https, DnsServer.H3].includes(server.type as any)) {
            server.path && (extra.path = server.path)
          }
        }
      }
      if (server.type === DnsServer.Hosts) {
        extra.path = server.hosts_path.reduce((p, c) => p.concat(c.split(',')), [] as string[])
        extra.predefined = Object.entries(server.predefined).reduce(
          (p, [k, v]) => ({ ...p, [k]: v.split(',') }),
          {},
        )
      } else if (server.type === DnsServer.Dhcp) {
        server.interface && (extra.interface = server.interface)
      } else if (server.type === DnsServer.FakeIP) {
        server.inet4_range && (extra.inet4_range = server.inet4_range)
        server.inet6_range && (extra.inet6_range = server.inet6_range)
      }
      return {
        tag: server.tag,
        type: server.type,
        ...extra,
      }
    }),
    rules: dns.rules.flatMap((rule) => {
      if (rule.type === RuleType.InsertionPoint || !rule.enable) {
        return []
      }
      const extra: Recordable = _generateRule({ ...rule, _isDns: true } as any, rule_set, inbounds)
      if (rule.type === RuleType.Inline && rule.payload.includes('__is_fake_ip')) {
        if (!dns.servers.find((v) => v.type === DnsServer.FakeIP)) {
          return []
        }
        delete extra.__is_fake_ip
      }
      const isRoute = rule.action === RuleAction.Route
      const isEvaluate = rule.action === RuleAction.Evaluate
      const isRouteOptions = rule.action === RuleAction.RouteOptions
      const isPredefined = rule.action === RuleAction.Predefined
      const isReject = rule.action === RuleAction.Reject
      if (isRoute || isEvaluate) {
        extra.server = getDnsServer(rule.server)
      }
      if (isEvaluate) {
        extra.tag = rule.tag
      }
      if (isRoute || isEvaluate || isRouteOptions) {
        rule.disable_cache && (extra.disable_cache = rule.disable_cache)
        rule.client_subnet && (extra.client_subnet = rule.client_subnet)
      }
      if (isRouteOptions || isPredefined) {
        if (typeof rule.server === 'string' && rule.server.startsWith('{')) {
          try {
            deepAssign(extra, JSON.parse(rule.server))
          } catch (e) {
            console.error('Failed to parse DNS options:', rule.server)
          }
        }
      }
      if (isReject) {
        extra.method = rule.server
      }
      if (rule.match_response) {
        extra.match_response =
          rule.match_response === '__true' ? true : getRuleTag(rule.match_response)
      }
      return extra
    }),
    disable_cache: dns.disable_cache,
    disable_expire: dns.disable_expire,
    cache_capacity: (dns as any).cache_capacity,
    reverse_mapping: (dns as any).reverse_mapping,
    optimistic: dns.optimistic,
    final: getDnsServer(dns.final),
    ...extra,
  }
}

export const generateDnsServerURL = (dnsServer: App.DnsServerConfig) => {
  const { type, server_port, path, server, interface: _interface } = dnsServer
  let address = ''
  if (type == DnsServer.Https) {
    address = `https://${server}${server_port ? ':' + server_port : ''}${path ? path : ''}`
  } else if (type == DnsServer.H3) {
    address = `h3://${server}${server_port ? ':' + server_port : ''}${path ? path : ''}`
  } else if (type == DnsServer.Dhcp) {
    address = `dhcp://${_interface}`
  } else if (type == DnsServer.FakeIP) {
    address =
      'fake-ip://' +
      (dnsServer.inet4_range ? dnsServer.inet4_range : '') +
      (dnsServer.inet6_range ? (dnsServer.inet4_range ? ',' : '') + dnsServer.inet6_range : '')
  } else if (type === DnsServer.Hosts) {
    address = 'hosts'
  } else if (type === DnsServer.Local) {
    address = 'local'
  } else {
    address = `${type}://${server}${server_port ? ':' + server_port : ''}`
  }
  return address
}

const _adaptToStableBranch = (_: Recordable) => {}

type GenerateConfigOptions = {
  enableStableConfigCompat?: boolean
  enablePluginProcessing?: boolean
  enableMixinProcessing?: boolean
  enableScriptProcessing?: boolean
}

export const generateConfig = async (
  originalProfile: App.Profile,
  options: GenerateConfigOptions = {},
) => {
  if (typeof options === 'boolean') {
    options = { enableStableConfigCompat: options }
  }
  const appSettings = useAppSettingsStore()
  const isMainBranch = appSettings.app.kernel.branch === Branch.Main

  const {
    enableStableConfigCompat = isMainBranch,
    enablePluginProcessing = true,
    enableMixinProcessing = true,
    enableScriptProcessing = true,
  } = options

  const profile = deepClone(originalProfile)
  // step 1
  let config: Recordable = {
    log: profile.log,
    experimental: generateExperimental(profile.experimental, profile.outbounds),
    http_clients: generateHttpClients(profile.route, profile.outbounds),
    inbounds: generateInbounds(profile.inbounds),
    outbounds: await generateOutbounds(profile.outbounds),
    route: generateRoute(profile.route, profile.inbounds, profile.outbounds, profile.dns),
    dns: generateDns(profile.dns, profile.route.rule_set, profile.inbounds, profile.outbounds),
  }

  // adapt to stable branch
  if (enableStableConfigCompat) {
    _adaptToStableBranch(config)
  } else {
    config.inbounds?.forEach((v: Recordable) => {
      if (v.type === Inbound.Tun) {
        delete v.stack
      }
    })
  }

  // step 2
  if (enablePluginProcessing) {
    const pluginsStore = usePluginsStore()
    config = await pluginsStore.onGenerateTrigger(config, originalProfile)
  }

  // step 3
  if (enableMixinProcessing) {
    const { priority, config: mixin } = originalProfile.mixin
    if (priority === 'mixin') {
      deepAssign(config, parse(mixin))
    } else if (priority === 'gui') {
      deepAssign(config, deepAssign(parse(mixin), config))
    }
  }

  // step 4
  if (enableScriptProcessing) {
    const fn = new window.AsyncFunction(
      'config',
      `${originalProfile.script.code}; return await onGenerate(config)`,
    )
    try {
      config = await fn(config)
    } catch (error: any) {
      throw error.message || error
    }

    if (typeof config !== 'object') {
      throw 'Wrong result'
    }
  }

  return config
}

export const generateConfigFile = async (
  profile: App.Profile,
  beforeWrite: (config: any) => Promise<any>,
) => {
  const header = `DO NOT EDIT - Generated by ${APP_TITLE}`

  const _config = await generateConfig(profile)
  const config = await beforeWrite(_config)

  config.experimental.cache_file.path = 'cache.db'

  await WriteFile(CoreConfigFilePath, JSON.stringify({ $schema: header, ...config }, null, 2))
}
