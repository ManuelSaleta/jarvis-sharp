namespace Jarvis.Sharp.State;

public record CandidateItem(
    int Index,
    string Title,
    int? Year = null,
    string MediaType = "Movie"
);

public record CandidateBatch(
    string BatchId,
    DateTimeOffset CreatedAt,
    IReadOnlyList<CandidateItem> Items
);
