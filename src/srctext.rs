//! A source text lexed without the front end: its code with string literals and comments blanked, its comments,
//! its line starts. Positions are in characters (headers.rs, datafix.rs).

/// srcscan.Source: the text, its code with strings and comments blanked, its comments (start, end, body).
pub struct Source {
    pub text: Vec<char>,
    pub code: Vec<char>,
    pub comments: Vec<(usize, usize, String)>,
    pub line_starts: Vec<usize>,
}

impl Source {
    pub fn new(text: &str) -> Source {
        let t: Vec<char> = text.chars().collect();
        let n = t.len();
        let mut code = t.clone();
        let mut comments = vec![];
        let mut i = 0;
        while i < n {
            // TOKEN: a "..." or '...' literal on one line, a // comment, a /* */ comment; else the next position
            let end = match t[i] {
                q @ ('"' | '\'') => {
                    let mut j = i + 1;
                    loop {
                        if j >= n || t[j] == '\n' {
                            break None;
                        }
                        if t[j] == '\\' {
                            if j + 1 >= n {
                                break None;
                            }
                            j += 2;
                            continue;
                        }
                        if t[j] == q {
                            break Some(j + 1);
                        }
                        j += 1;
                    }
                }
                '/' if i + 1 < n && t[i + 1] == '/' => {
                    let mut j = i + 2;
                    while j < n && t[j] != '\n' {
                        j += 1;
                    }
                    comments.push((i, j, t[i + 2..j].iter().collect()));
                    Some(j)
                }
                '/' if i + 1 < n && t[i + 1] == '*' => {
                    let mut j = i + 2;
                    let mut e = None;
                    while j + 1 < n {
                        if t[j] == '*' && t[j + 1] == '/' {
                            e = Some(j + 2);
                            break;
                        }
                        j += 1;
                    }
                    if let Some(e) = e {
                        comments.push((i, e, t[i + 2..e - 2].iter().collect()));
                    }
                    e
                }
                _ => None,
            };
            match end {
                Some(e) => {
                    for c in code.iter_mut().take(e).skip(i) {
                        if *c != '\n' {
                            *c = ' ';
                        }
                    }
                    i = e;
                }
                None => i += 1,
            }
        }
        let mut line_starts = vec![0];
        line_starts.extend(t.iter().enumerate().filter(|(_, c)| **c == '\n').map(|(i, _)| i + 1));
        Source { text: t, code, comments, line_starts }
    }

    pub fn line_of(&self, off: usize) -> usize {
        self.line_starts.partition_point(|&s| s <= off)
    }

    /// The offset of a (line, column) position, both from 1.
    pub fn offset(&self, line: i64, col: i64) -> usize {
        let l = (line.min(self.line_starts.len() as i64) - 1).max(0) as usize;
        (self.line_starts[l] as i64 + col - 1).max(0) as usize
    }
}
