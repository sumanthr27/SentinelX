import json
from pathlib import Path

import faiss
import joblib
import numpy as np
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter
from sklearn.feature_extraction.text import TfidfVectorizer

PLAYBOOKS_DIR = Path("docs/playbooks")
INDEX_PATH = Path("models/playbooks.faiss")
VECTORIZER_PATH = Path("models/playbooks_tfidf.joblib")
CHUNKS_PATH = Path("models/playbooks_chunks.json")


def build_index() -> None:
    docs: list[Document] = []
    for md_file in sorted(PLAYBOOKS_DIR.glob("*.md")):
        content = md_file.read_text(encoding="utf-8")
        docs.append(Document(page_content=content, metadata={"source": md_file.name}))

    if not docs:
        raise FileNotFoundError(f"No .md playbooks found in {PLAYBOOKS_DIR}")

    splitter = RecursiveCharacterTextSplitter(chunk_size=500, chunk_overlap=80)
    chunks = splitter.split_documents(docs)
    texts = [c.page_content for c in chunks]

    # Prefix each chunk with its filename so topic keywords carry clear signal
    enriched_texts = [f"{c.metadata['source']} {c.page_content}" for c in chunks]
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english")
    matrix = vectorizer.fit_transform(enriched_texts).toarray()
    vectors = np.ascontiguousarray(matrix, dtype="float32")
    faiss.normalize_L2(vectors)

    index = faiss.IndexFlatIP(vectors.shape[1])
    index.add(vectors)

    INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    faiss.write_index(index, str(INDEX_PATH))
    joblib.dump(vectorizer, VECTORIZER_PATH)
    chunk_records = [{"source": c.metadata["source"], "content": t} for c, t in zip(chunks, texts)]
    CHUNKS_PATH.write_text(json.dumps(chunk_records, indent=2), encoding="utf-8")

    print(f"Indexed {len(docs)} playbooks -> {len(chunks)} chunks in FAISS ({vectors.shape[1]} dims)")


def retrieve_playbooks(query: str, k: int = 2) -> list[dict]:
    if not INDEX_PATH.exists():
        build_index()

    index = faiss.read_index(str(INDEX_PATH))
    vectorizer: TfidfVectorizer = joblib.load(VECTORIZER_PATH)
    chunks: list[dict] = json.loads(CHUNKS_PATH.read_text(encoding="utf-8"))

    q_vec = vectorizer.transform([query]).toarray()
    q_vec = np.ascontiguousarray(q_vec, dtype="float32")
    faiss.normalize_L2(q_vec)

    scores, indices = index.search(q_vec, k)
    results = []
    for score, idx in zip(scores[0], indices[0]):
        if idx < 0:
            continue
        results.append({
            "source": chunks[idx]["source"],
            "score": round(float(score), 4),
            "content": chunks[idx]["content"],
        })
    return results


if __name__ == "__main__":
    build_index()
    test_queries = [
        "12 failed SSH logins followed by success from brute force IP",
        "sudo /bin/bash root shell privilege escalation",
        "large outbound data upload port 4444 C2 server",
    ]
    print("\n--- RAG Retrieval Test ---")
    for q in test_queries:
        hits = retrieve_playbooks(q, k=1)
        top = hits[0]
        print(f"  Query : {q}")
        print(f"  Match : {top['source']} (similarity={top['score']})\n")