import { useEffect, useState } from "react";
import { Menu, Search, X } from "lucide-react";
import { Link, useInRouterContext, useLocation, useNavigate } from "react-router-dom";
import { BrandLogo } from "./BrandLogo";
import { Button } from "./ui/Button";
import styles from "./layout.module.css";

const HOME_ANCHORS = [
  { label: "Scanner", hash: "#scanner" },
  { label: "How it works", hash: "#how-it-works" },
  { label: "Privacy", hash: "#privacy" },
  { label: "About", hash: "#about" },
] as const;

export interface NavbarProps {
  onStartScanning?: () => void;
}

interface NavbarViewProps {
  onStartScanning?: () => void;
  pathname: string;
  onNavigateToScanner: () => void;
  useRouterLinks: boolean;
}

function NavbarView({
  onStartScanning,
  pathname,
  onNavigateToScanner,
  useRouterLinks,
}: NavbarViewProps) {
  const [menuOpen, setMenuOpen] = useState(false);
  const isResearchRoute = pathname.startsWith("/research");

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  const handleStartClick = () => {
    setMenuOpen(false);
    if (isResearchRoute && useRouterLinks) {
      onNavigateToScanner();
      return;
    }
    if (onStartScanning) {
      onStartScanning();
      return;
    }
    const target = document.getElementById("scanner-url-input");
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.focus();
    } else if (useRouterLinks) {
      onNavigateToScanner();
    }
  };

  const renderAnchor = (
    item: (typeof HOME_ANCHORS)[number],
    className: string,
    closeMenu?: boolean,
  ) => {
    if (isResearchRoute && useRouterLinks) {
      const to = item.hash === "#scanner" ? "/" : `/${item.hash}`;
      return (
        <Link
          to={to}
          className={className}
          onClick={closeMenu ? () => setMenuOpen(false) : undefined}
        >
          {item.label}
        </Link>
      );
    }
    return (
      <a
        href={item.hash}
        className={className}
        onClick={closeMenu ? () => setMenuOpen(false) : undefined}
      >
        {item.label}
      </a>
    );
  };

  const renderResearchLink = (className: string, closeMenu?: boolean) => {
    const activeCls = isResearchRoute ? `${className} ${styles.navLinkActive}` : className;
    if (useRouterLinks) {
      return (
        <Link
          to="/research"
          className={activeCls}
          aria-current={isResearchRoute ? "page" : undefined}
          onClick={closeMenu ? () => setMenuOpen(false) : undefined}
        >
          Research
        </Link>
      );
    }
    return (
      <a
        href="/research"
        className={activeCls}
        aria-current={isResearchRoute ? "page" : undefined}
        onClick={closeMenu ? () => setMenuOpen(false) : undefined}
      >
        Research
      </a>
    );
  };

  return (
    <header className={styles.header}>
      <div className={`wk-container ${styles.navInner}`}>
        {useRouterLinks ? (
          <Link to="/" className={styles.brandLink} aria-label="WebKnit Home">
            <BrandLogo size="md" />
          </Link>
        ) : (
          <a href="#scanner" className={styles.brandLink} aria-label="WebKnit Home">
            <BrandLogo size="md" />
          </a>
        )}

        <nav className={styles.desktopNav} aria-label="Primary navigation">
          <ul className={styles.navList}>
            {HOME_ANCHORS.map((item) => (
              <li key={item.hash}>{renderAnchor(item, styles.navLink)}</li>
            ))}
            <li>{renderResearchLink(styles.navLink)}</li>
          </ul>
          <Button variant="primary" size="md" onClick={handleStartClick}>
            <Search size={16} aria-hidden="true" />
            {isResearchRoute ? "Open scanner" : "Start scanning"}
          </Button>
        </nav>

        <button
          type="button"
          className={styles.mobileMenuButton}
          aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
          aria-expanded={menuOpen}
          aria-controls="mobile-nav-drawer"
          onClick={() => setMenuOpen((prev) => !prev)}
        >
          {menuOpen ? <X size={20} aria-hidden="true" /> : <Menu size={20} aria-hidden="true" />}
        </button>
      </div>

      {menuOpen && (
        <nav
          id="mobile-nav-drawer"
          className={styles.mobileDrawer}
          aria-label="Mobile navigation"
        >
          <ul className={styles.mobileNavList}>
            {HOME_ANCHORS.map((item) => (
              <li key={item.hash}>{renderAnchor(item, styles.mobileNavLink, true)}</li>
            ))}
            <li>{renderResearchLink(styles.mobileNavLink, true)}</li>
          </ul>
          <Button
            variant="primary"
            size="md"
            onClick={handleStartClick}
            style={{ width: "100%" }}
          >
            <Search size={16} aria-hidden="true" />
            {isResearchRoute ? "Open scanner" : "Start scanning"}
          </Button>
        </nav>
      )}
    </header>
  );
}

function RouterAwareNavbar({ onStartScanning }: NavbarProps) {
  const location = useLocation();
  const navigate = useNavigate();
  return (
    <NavbarView
      onStartScanning={onStartScanning}
      pathname={location.pathname}
      onNavigateToScanner={() => navigate("/")}
      useRouterLinks
    />
  );
}

export function Navbar({ onStartScanning }: NavbarProps) {
  const inRouter = useInRouterContext();
  if (inRouter) {
    return <RouterAwareNavbar onStartScanning={onStartScanning} />;
  }
  return (
    <NavbarView
      onStartScanning={onStartScanning}
      pathname="/"
      onNavigateToScanner={() => {}}
      useRouterLinks={false}
    />
  );
}
