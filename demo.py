"""Run the two-policy comparison and print the trace."""

from lab.demo import compare, render

if __name__ == "__main__":
    traces = compare()
    print(render(traces))
    print("JSON traces written to runs/*.json")
