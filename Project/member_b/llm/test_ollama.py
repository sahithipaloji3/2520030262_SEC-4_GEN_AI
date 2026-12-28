from langchain_ollama import ChatOllama

# Connect to local Ollama model
llm = ChatOllama(
    model="llama3.2:latest",
    temperature=0
)

# Send a test message
response = llm.invoke("Hello! Introduce yourself in one sentence.")

# Display response
print("\nOllama Response:")