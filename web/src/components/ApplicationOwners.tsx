
export interface ApplicationOwner {
    id: string;
    name: string;
    picture: string | null;
}

export function ApplicationOwners({ owners }: { owners: ApplicationOwner[] }) {
    if (!owners.length) {
        return <p className="p-2 text-sm text-muted-foreground">No provider details are available.</p>;
    }

    return (
        <div role="list" aria-label="Application owners" className="max-h-48 min-w-[200px] space-y-1 overflow-y-auto p-2">
            {owners.map((owner) => (
                <div role="listitem" key={owner.id} className="flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-muted/50">
                    {owner.picture ? (
                        <img src={owner.picture} alt="" className="size-8 shrink-0 rounded-full object-cover" />
                    ) : (
                        <div className="flex size-8 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold">
                            {owner.name.slice(0, 1).toUpperCase() || "?"}
                        </div>
                    )}
                    <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium">{owner.name}</p>
                    </div>
                </div>
            ))}
        </div>
    );
}
