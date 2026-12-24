/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.markdown;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;

import org.commonmark.Extension;
import org.commonmark.ext.footnotes.FootnotesExtension;
import org.commonmark.ext.gfm.tables.*;
import org.commonmark.ext.heading.anchor.HeadingAnchorExtension;
import org.commonmark.node.*;
import org.commonmark.parser.Parser;
import org.commonmark.renderer.html.*;

/**
 * Program to convert a Markdown file to an HTML file
 */
public class MarkdownToHtml {

	/**
	 * Converts a Markdown file to an HTML file
	 * 
	 * @param args An array of 2 arguments: The path of the markdown file to convert, and the path
	 *   to save the new HTML file to
	 * @throws Exception If invalid arguments are passed in, or if there is an issue writing the
	 *   new HTML file
	 */
	public static void main(String[] args) throws Exception {

		// Validate input
		if (args.length != 2) {
			throw new Exception("Expected 2 arguments, got " + args.length);
		}
		if (!args[0].toLowerCase().endsWith(".md")) {
			throw new Exception("First argument doesn't not end with .md");
		}

		File inFile = new File(args[0]).getCanonicalFile();

		// Setup the CommonMark Library with the needed extension libraries
		List<Extension> extensions = List.of(HeadingAnchorExtension.create(),
			FootnotesExtension.create(), TablesExtension.create());
		Parser parser = Parser.builder().extensions(extensions).build();
		HtmlRenderer renderer = HtmlRenderer.builder()
				.extensions(extensions)
				.attributeProviderFactory(new TableAttributeProvider())
				.attributeProviderFactory(new HeadingAttributeProvider())
				.attributeProviderFactory(new CodeAttributeProvider())
				.attributeProviderFactory(context -> new LinkAttributeProvider(inFile))
				.build();

		// Create output directory (if necessary)
		File outFile = new File(args[1]).getCanonicalFile();
		if (!outFile.getParentFile().isDirectory() && !outFile.getParentFile().mkdirs()) {
			throw new Exception("Failed to create: " + outFile.getParent());
		}

		// Generate and write the HTML (as UTF-8)
		String html;
		try (Reader in = Files.newBufferedReader(inFile.toPath(), StandardCharsets.UTF_8)) {
			html = renderer.render(parser.parseReader(in));
		}
		try (Writer out = Files.newBufferedWriter(outFile.toPath(), StandardCharsets.UTF_8)) {
			out.write("<meta charset=\"UTF-8\">\n");
			out.write(html);
		}
	}

	/**
	 * Class to add custom style to tables
	 */
	private static class TableAttributeProvider
			implements AttributeProvider, AttributeProviderFactory {
		@Override
		public AttributeProvider create(AttributeProviderContext attributeProviderContext) {
			return new TableAttributeProvider();
		}

		@Override
		public void setAttributes(Node node, String tagName, Map<String, String> attributes) {
			if (node instanceof TableBlock || node instanceof TableCell) {
				attributes.put("style",
					"border: 1px solid black; border-collapse: collapse; padding: 5px;");
			}
		}
	}

	/**
	 * Class to add custom style to headings
	 */
	private static class HeadingAttributeProvider
			implements AttributeProvider, AttributeProviderFactory {
		@Override
		public AttributeProvider create(AttributeProviderContext attributeProviderContext) {
			return new HeadingAttributeProvider();
		}

		@Override
		public void setAttributes(Node node, String tagName, Map<String, String> attributes) {
			if (node instanceof Heading heading && heading.getLevel() <= 2) {
				attributes.put("style",
					"border-bottom: solid 1px; border-bottom-color: #cccccc; padding-bottom: 8px;");
			}
		}
	}

	/**
	 * Class to add custom style to code tags and code blocks
	 */
	private static class CodeAttributeProvider
			implements AttributeProvider, AttributeProviderFactory {

		@Override
		public AttributeProvider create(AttributeProviderContext attributeProviderContext) {
			return new CodeAttributeProvider();
		}

		@Override
		public void setAttributes(Node node, String tagName, Map<String, String> attributes) {
			// NOTE: This method will get called on both the <pre> and <code> tags, so be careful
			// not to apply things twice

			if (node instanceof FencedCodeBlock && tagName.equals("pre")) {
				StringBuilder sb = new StringBuilder();
				sb.append("background: #f4f4f4;");
				sb.append("border: 1px solid #ddd;");
				sb.append("border-left: 3px solid #f36d33;");
				sb.append("color: #666;");
				sb.append("display: block;");
				sb.append("font-family: monospace;");
				sb.append("line-height: 1.6;");
				sb.append("margin-bottom: 1.6em;");
				sb.append("max-width: 100%;");
				sb.append("overflow: auto;");
				sb.append("padding: 1em 1.5em;");
				sb.append("page-break-inside: avoid;");
				sb.append("word-wrap: break-word;");
				attributes.put("style", sb.toString());
			}
			else if (node instanceof Code || node instanceof IndentedCodeBlock) {
				StringBuilder sb = new StringBuilder();
				sb.append("background: #f4f4f4;");
				sb.append("font-family: monospace;");
				attributes.put("style", sb.toString());
			}
		}
	}

	/**
	 * Class to help adjust links to Markdown files to instead become links to HTML files
	 */
	private static class LinkAttributeProvider implements AttributeProvider {

		private final boolean isGettingStarted;

		private LinkAttributeProvider(File inFile) {
			isGettingStarted = inFile.getName().equals("GettingStarted.md");
		}

		@Override
		public void setAttributes(Node node, String tagName, Map<String, String> attributes) {
			if (node instanceof Link) {
				fixupLinks(attributes);
			}
		}

		private void fixupLinks(Map<String, String> attributes) {
			String href = attributes.get("href");

			// Ignore local anchor links
			if (href == null || href.startsWith("#")) {
				return;
			}

			// Ignore fully qualified URL's
			if (href.toLowerCase().startsWith("http://") ||
				href.toLowerCase().startsWith("https://")) {
				return;
			}

			// Convert .md links to .html links, preserving any anchor
			int anchorIndex = href.indexOf('#');
			String path = anchorIndex != -1 ? href.substring(0, anchorIndex) : href;
			String anchor = anchorIndex != -1 ? href.substring(anchorIndex) : "";

			// GettingStarted.html moves from GhidraDocs to the distribution root.
			if (isGettingStarted) {
				path = switch (path) {
					case "../Ghidra/Features/PyGhidra/src/main/py/README.md" ->
						path.substring("../".length());
					case "../GhidraBuild/EclipsePlugins/GhidraDev/GhidraDevPlugin/README.md" ->
						"Extensions/Eclipse/GhidraDev/README.md";
					default -> path;
				};
			}

			if (path.toLowerCase().endsWith(".md")) {
				href = path.substring(0, path.length() - 2) + "html" + anchor;
			}

			// Fixup known differences between repository link and release links
			href = switch (href) {
				case String s when s.contains("src/main/py") -> s.replace("src/main/py", "pypkg");
				case String s when s.contains("src/main/java") -> null;
				default -> href;
			};

			if (href != null) {
				attributes.put("href", href);
			}
			else {
				attributes.remove("href");
			}
		}
	}
}
