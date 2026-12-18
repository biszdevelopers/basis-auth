import { startAuthentication } from "@simplewebauthn/browser";
import { useCallback, useEffect, useState } from "react";
import { ArrowRight, Building, Check, CircleAlert, CircleQuestionMark, ExternalLink, KeyRound, User } from "lucide-react";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "./ui/card";
import { Spinner } from "./ui/spinner";
import { Fade } from "./ui/fade";
import { cn } from "@/lib/utils";
import { Label } from "./ui/label";
import { Button } from "./ui/button";
import { Separator } from "./ui/separator";
import { MicrosoftLogo } from "./icons/microsoft";
import { HoverCard, HoverCardContent, HoverCardTrigger } from "./ui/hover-card";
import { Profile } from "./Profile";
import { useToast } from "./ui/toast";
import { describeScopes, type ScopeDescription } from "@/lib/scope-description";
import { ApplicationOwners, type ApplicationOwner } from "./ApplicationOwners";

export interface StatusError {
    status: number;
    error: string;
    code: number;
    error_description: string;
}

export interface Status {
    loading: boolean;
    page: string;
    error?: StatusError;
    login?: AuthorizeSession;
}

export interface PublicClientInformation {
    id: string;
    name: string;
    owners: ApplicationOwner[];
}

export interface AuthorizeSession {
      uid: string;
      prompt: "login" | "consent";
      clientId: string;
      scopes: string[],
      resources: string[],
      accountId: string,
      csrfToken: string,
      microsoftConfigured: boolean,
      passkeysEnabled?: boolean,
      recoveryCodesEnabled?: boolean,
      accountCenterEnabled?: boolean,
      loginHint?: string | null;
      federationProviders?: { id: string; name: string }[];
};

function showAcceptedLoginTypes() {
    return<></>;
}

function assignSafeRedirect(value: string) {
    try {
        const target = new URL(value, window.location.origin);
        if (target.username || target.password) return false;
        if (target.protocol !== "https:" && target.protocol !== "http:") return false;
        window.location.assign(target.toString());
        return true;
    } catch {
        return false;
    }
}

export function LoginCard({
    stat,
    client,
    onLogout,
    onProfileReady,
}: {
    stat: Status;
    client?: PublicClientInformation;
    onLogout: () => Promise<void>;
    onProfileReady: () => void;
}) {

    const [hold, setHold] = useState<false | "microsoft" | "passkey" | "consent" | "logout">(false);
    const [loadingExited, setLoadingExited] = useState(false);
    const { toast } = useToast();
    const scopes = describeScopes(stat.login?.scopes ?? []);
    const visibleScopes = scopes.length > 3 ? scopes.slice(0, 2) : scopes;
    const hiddenScopes = scopes.length > 3 ? scopes.slice(2) : [];
    const allowsCommon = false;
    const firstPartyOnly = true;

    const scopeItem = (scope: ScopeDescription) => (
        <li key={scope.scope} className={cn(" text-foreground flex items-center gap-2")}>
            {scope.sensitive ? <CircleAlert className="size-4 text-orange-500" /> : <Check className="size-4 text-devconnect" />}
            {scope.description} 
        </li>
    );

    const loadingFinishedExiting = useCallback(() => {
        setLoadingExited(true);
    }, []);

    useEffect(() => {
        if (stat.loading) setLoadingExited(false);
    }, [stat.loading]);

    const visitMicrosoft = async () => {
        if (!stat.login?.uid) return;
        setHold("microsoft")
        try {
            const response = await fetch("/oauth/upstream/microsoft?uid=" + encodeURIComponent(stat.login.uid), {
                headers: { Accept: "application/json" },
            });
            const body: unknown = response.ok ? await response.json() : undefined;
            if (
                !body ||
                typeof body !== "object" ||
                !("redirectTo" in body) ||
                typeof body.redirectTo !== "string"
            ) {
                throw new Error("Microsoft login did not return a redirect");
            }
            if (!assignSafeRedirect(body.redirectTo)) {
                throw new Error("Login flow returned an unsafe redirect");
            }
        } catch {
            toast({
                title: "Could not start Microsoft login",
                description: "Please try again.",
            });
            setHold(false);
        }
    }

    const visitPasskey = async () => {
        setHold("passkey");
        try {
            const optionsResponse = await fetch("/oauth/passkey/options", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: "{}",
            });
            if (!optionsResponse.ok) throw new Error("Passkey options unavailable");
            const options = await optionsResponse.json();
            const assertion = await startAuthentication({ optionsJSON: options });
            const verifyResponse = await fetch("/oauth/passkey/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ response: assertion }),
            });
            if (!verifyResponse.ok) throw new Error("Passkey verification failed");
            await onLogout();
            setHold(false);
        } catch {
            toast({
                title: "Could not sign in with a passkey",
                description: "Try again or use Microsoft sign-in.",
            });
            setHold(false);
        }
    };

    const submitConsent = async (action: "allow" | "deny") => {
        if (!stat.login?.uid || !stat.login.csrfToken) return;
        setHold("consent");
        try {
            const response = await fetch(`/oauth/interaction/${encodeURIComponent(stat.login.uid)}/consent`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "x-csrf-token": stat.login.csrfToken,
                },
                body: JSON.stringify({ action }),
            });
            const body: unknown = response.ok ? await response.json() : undefined;
            if (
                !body ||
                typeof body !== "object" ||
                !("redirectTo" in body) ||
                typeof body.redirectTo !== "string"
            ) {
                throw new Error("Consent did not return a redirect");
            }
            if (!assignSafeRedirect(body.redirectTo)) {
                throw new Error("Login flow returned an unsafe redirect");
            }
        } catch {
            toast({
                title: "Could not save your choice",
                description: "Please try again.",
            });
            setHold(false);
        }
    };

    const logout = async () => {
        setHold("logout");
        try {
            const response = await fetch("/oauth/logout", {
                method: "POST",
                headers: { Accept: "application/json" },
            });
            if (!response.ok) throw new Error("Logout failed");

            await onLogout();
            setHold(false);
            
        } catch {
            toast({
                title: "Could not sign out",
                description: "Please try again.",
            });
            setHold(false);
        }
    };

    useEffect(() => {
        if (!stat.error) return;
        console.error(`${stat.error.error_description} (${stat.error.code})`);
    }, [stat.error]);

    return (
        <Card className="relative m-0 h-dvh w-full overflow-y-auto rounded-none shadow-none ring-0 sm:m-auto sm:h-80 sm:w-80 sm:overflow-hidden sm:rounded-2xl sm:shadow-md sm:ring-1">
            <Fade show={stat.loading} onExited={loadingFinishedExiting}>
                <Spinner
                    className="absolute top-1/2 left-1/2 size-6 -translate-x-1/2 -translate-y-1/2"
                />
            </Fade>
            <div data-testid="main-content" className={cn("sm:flex flex-col justify-between h-full transition-opacity duration-300", (!stat.loading && loadingExited && (stat.page == "content" || stat.page == "login" || stat.page == "consent")) ? "opacity-100" : "pointer-events-none opacity-0", hold && "pointer-events-none")}>
                <CardHeader className="flex-1 px-0 sm:px-(--card-spacing)">
                    <Label className="font-mono text-devconnect glow flicker px-(--card-spacing) sm:px-0">DevConnect</Label>
                    <Separator className="m-0 mt-4 sm:hidden" />
                </CardHeader>

                <CardContent className="flex-8 ">
                    {stat.error && (

                        <div className="flex flex-col justify-start gap-2 mt-4 sm:mt-0">
                            <div className="flex flex-row items-center gap-2">
                                <CircleAlert id="err-icon" className="size-5 text-destructive [&_circle]:fill-current [&_line]:stroke-card" />
                                <Label htmlFor="err-icon" className="bold text-xl">Unable to Login</Label>
                            </div>

                            <div>
                                {stat.error.error === "access_denied" ? (
                                    <p className="text-sm">Your account is not allowed to sign in to {client?.name ?? "this application"}. Contact the
                                    {" "}
                                    <HoverCard openDelay={200} closeDelay={200}>
                                        <HoverCardTrigger asChild>
                                            <button type="button" className="text-primary inline">
                                                <User className="size-4 inline"/>
                                                {" "}application provider
                                            </button>
                                        </HoverCardTrigger>
                                        <HoverCardContent className="p-0"><ApplicationOwners owners={client?.owners ?? []} /></HoverCardContent></HoverCard>
                                    {" "}
                                    for assistance.</p>
                                ) : (
                                    <>
                                    <Label className="text-sm">Your request could not be completed because an error had occured. This is likely not your fault.</Label>
                                    <Label className="text-sm mt-4">Head back to {client?.name ?? "the application"} and try starting the login process again.</Label>
                                    </>
                                )}
                            </div>
                            {stat.error.error === "access_denied" && (
                                <Button disabled={Boolean(hold)} onClick={logout} className="mt-4">
                                    {hold === "logout" ? <Spinner /> : "Log out and switch an account"}
                                </Button>
                            )}
                        </div>
                    )}
                    {stat.page == "login" && (
                        <div className="flex flex-col gap-2 justify-between mt-4 sm:mt-0">

                        <Label className="mt-2">Sign in to<Label className="text-devconnect">{client?.name ?? "this application"}</Label></Label>
                        <Label className="text-muted-foreground">{stat.login?.passkeysEnabled ? "Choose a sign-in method below" : "with the only method below"}</Label>
                        
                        {stat.login?.microsoftConfigured !== false && (
                        <Button className="gap-2" disabled={Boolean(hold)} onClick={visitMicrosoft}>
                            {hold !== "microsoft" ? <><MicrosoftLogo className="size-4" />
                            Microsoft</> : <Spinner></Spinner>}
                        </Button>
                        )}
                        {stat.login?.passkeysEnabled && (
                        <Button variant="outline" className="gap-2" disabled={Boolean(hold)} onClick={visitPasskey}>
                            {hold !== "passkey" ? <><KeyRound className="size-4" />
                            Sign in with a passkey</> : <Spinner></Spinner>}
                        </Button>
                        )}
                        {stat.login?.federationProviders?.map((provider) => (
                        <Button key={provider.id} variant="outline" className="gap-2" disabled={Boolean(hold)} onClick={() => {
                            window.location.assign(`/oauth/federation/${encodeURIComponent(provider.id)}/start`);
                        }}>
                            Sign in with {provider.name}
                        </Button>
                        ))}
                        {stat.login?.accountCenterEnabled && (
                        <a href="/account" className="text-xs text-primary hover:underline">Manage passkeys and account security</a>
                        )}
                        <div className="flex flex-row items-center mt-1">
                            <Building className="size-4 text-muted-foreground mr-1" />
                            {firstPartyOnly ? <><Label className="text-muted-foreground text-xs">A&nbsp;</Label>
                            <HoverCard openDelay={200} closeDelay={200}>
                                <HoverCardTrigger asChild>

                                    
                                    
                                    <Label className="text-xs text-primary">BIBS·C Organization</Label>
                                    
                                </HoverCardTrigger>
                                <HoverCardContent>
                                    <Label>Must be one of the following:</Label>
                                    <div className="flex flex-col gap-1 mt-3">
                                        <Label><a href="https://basischina.com" target="_blank" rel="noopener noreferrer" className="text-primary">basischina.com</a></Label>
                                        <Label><a href="https://basis-global.com" target="_blank" rel="noopener noreferrer" className="text-primary">basis-global.com</a></Label>
                                    </div>
                                </HoverCardContent>
                            </HoverCard>
                            <Label className="text-muted-foreground text-xs">&nbsp;account is required.</Label></> :
                            <Label className="text-muted-foreground text-xs">
                                {allowsCommon
                                    ? "Personal and organizational Microsoft accounts are accepted."
                                    : "An organizational Microsoft account is required."}
                            </Label>}
                        </div>
                    <Label className="text-muted-foreground text-xs">You will be redirected back to DevConnect after completing Microsoft Login.</Label>
                        </div>
                        
                    )}

                    {stat.page == "consent" && (
                        <div className="flex flex-col gap-2 mt-6 sm:mt-2">
                            <Profile
                                size="responsive"
                                disabled={hold === "logout" || hold === "consent"}
                                onLogout={logout}
                                onReady={onProfileReady}
                            />
                            <Label className="mt-4 sm:mt-2">Allow <Label className="text-devconnect">{client?.name ?? "this application"}</Label> to...</Label>
                            <ul className="space-y-1">
                            {visibleScopes.map(scopeItem)}
                            {hiddenScopes.length > 0 && (
                                <li>
                                    <HoverCard openDelay={10} closeDelay={200}>
                                    <HoverCardTrigger asChild>
                                        <button type="button" className="text-devconnect hover:underline">+{hiddenScopes.length} more...</button>
                                        </HoverCardTrigger>
                                        <HoverCardContent className="w-80">
                                            <ul className="space-y-2">
                                                {hiddenScopes.map(scopeItem)}
                                            </ul>
                                        </HoverCardContent>
                                    </HoverCard>
                                </li>
                            )}
                            </ul>
                            <div className="mt-2 flex justify-start gap-2">
                                <Button size="sm" disabled={Boolean(hold)} onClick={() => submitConsent("allow")}>Allow</Button>
                                <Button variant="outline" size="sm" disabled={Boolean(hold)} onClick={() => submitConsent("deny")}>Deny</Button>
                                
                            </div>
                        </div>
                    )}

                    
                </CardContent>

                <CardFooter className="flex-1 items-center justify-between mt-8">
                        
                    

                    <div className="hover:underline underline-offset-2 flex gap-1 cursor-pointer text-devconnect items-center">
                        <a className="text-xs" href={"https://bisz.dev/DevConnectAbuse?ref=" + encodeURIComponent(client?.id ?? "")} target="_blank" rel="noopener noreferrer">Report Abuse</a>
                        <ExternalLink className="size-3"></ExternalLink>
                    </div>
                    

                    <HoverCard openDelay={200} closeDelay={200}>
                        <HoverCardTrigger asChild>
                            <button
                                type="button"
                                className="flex cursor-pointer items-center gap-2 text-muted-foreground"
                            >
                                <CircleQuestionMark className="size-3"></CircleQuestionMark>
                                <Label className="text-xs">Why am I here?</Label>
                            </button>
                        </HoverCardTrigger>
                        <HoverCardContent className="flex flex-col gap-4">
                            <p>
                                <span className="font-mono text-devconnect glow pr-1">DevConnect</span>
                                is used as a SSO (<a className="hover:underline underline-offset-2 text-devconnect" href="https://bisz.dev/DevConnect">Single Sign-On</a>) service proxy{client && <> by<span className="text-devconnect px-1">{client.name}</span></>} to request basischina-related services and information (such as your school email and teams username).
                            </p>
                            <p>
                                This allows student and personal applications to link with your school account
                                without constantly requesting the school IT team to verify those applications.
                            </p>
                            <p>
                                However, <span className="font-mono text-devconnect glow px-1">DevConnect</span> is not a
                                permit to bypass school regulations and rules.
                            </p>
                            <div className="flex items-center gap-1"> 
                                <a href="https://bisz.dev/DevConnectFAQ" target="_blank" rel="noopener noreferrer" className="hover:underline underline-offset-2 text-devconnect">Find out more about DevConnect </a>
                                <ArrowRight className="size-3 text-devconnect"></ArrowRight>
                            </div>
                        </HoverCardContent>
                    </HoverCard>
                </CardFooter>
            </div>
        </Card>
    )

}
