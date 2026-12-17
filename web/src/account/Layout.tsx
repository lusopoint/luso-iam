import {
  AppShell,
  Badge,
  type NavSection,
  navItemClass,
} from '@lusopoint/luso-ui'
import {
  House,
  LogOut,
  MonitorSmartphone,
  Settings,
  ShieldCheck,
} from 'lucide-react'
import { NavLink, Outlet, useOutletContext } from 'react-router-dom'
import { displayName, type Me } from './api'

export interface AccountContext {
  me: Me
  reload: () => void
}

export const useAccount = () => useOutletContext<AccountContext>()

const ICON = { size: 18 } as const

const navSections = (isAdmin: boolean): NavSection[] => {
  const sections: NavSection[] = [
    {
      items: [
        { href: '/', label: 'Overview', end: true, icon: <House {...ICON} /> },
        {
          href: '/security',
          label: 'Security',
          icon: <ShieldCheck {...ICON} />,
        },
        {
          href: '/devices',
          label: 'Devices',
          icon: <MonitorSmartphone {...ICON} />,
        },
      ],
    },
  ]
  if (isAdmin) {
    sections.push({
      title: 'Administration',
      items: [
        // the admin console has its own router (base /account/admin, see
        // main.tsx): full page navigation, not a client-side route
        {
          href: '/account/admin/',
          label: 'Admin console',
          icon: <Settings {...ICON} />,
          external: true,
        },
      ],
    })
  }
  return sections
}

const Layout = ({ me, reload }: AccountContext) => (
  <AppShell
    brand={
      <div className="flex items-center gap-2">
        <ShieldCheck size={22} className="text-primary" />
        <span className="text-sm font-black uppercase tracking-tightest text-on-surface">
          LusoIAM&nbsp;Account
        </span>
      </div>
    }
    sections={navSections(me.user.is_admin)}
    renderNavItem={(item, { close }) =>
      item.external ? (
        <a href={item.href} onClick={close} className={navItemClass(false)}>
          {item.icon}
          <span className="flex-1 truncate">{item.label}</span>
        </a>
      ) : (
        <NavLink
          to={item.href}
          end={item.end}
          onClick={close}
          className={({ isActive }) => navItemClass(isActive)}
        >
          {item.icon}
          <span className="flex-1 truncate">{item.label}</span>
        </NavLink>
      )
    }
    identity={
      <span className="flex items-center gap-2">
        <span className="hidden sm:inline">Signed in as</span>
        <span className="truncate font-semibold text-on-surface">
          {displayName(me.user)}
        </span>
        {me.user.is_admin && <Badge status="operational" label="admin" />}
      </span>
    }
    actions={
      <a
        href="/cas/logout"
        className="inline-flex h-10 items-center gap-2 rounded-xl px-3 text-sm font-semibold text-on-surface-variant transition-colors hover:bg-surface-container hover:text-on-surface"
      >
        <LogOut size={16} />
        <span className="hidden sm:inline">Sign out</span>
      </a>
    }
  >
    <Outlet context={{ me, reload } satisfies AccountContext} />
  </AppShell>
)

export default Layout
