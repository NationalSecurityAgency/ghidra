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
package ghidra.app.plugin.core.functiongraph;

import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;

import javax.swing.JComponent;

import docking.widgets.OptionDialog;
import docking.widgets.filechooser.GhidraFileChooser;
import docking.widgets.filechooser.GhidraFileChooserMode;
import edu.uci.ics.jung.visualization.*;
import edu.uci.ics.jung.visualization.renderers.Renderer;
import edu.uci.ics.jung.visualization.renderers.Renderer.Edge;
import edu.uci.ics.jung.visualization.renderers.Renderer.Vertex;
import edu.uci.ics.jung.visualization.transform.MutableTransformer;
import generic.util.image.ImageUtils;
import ghidra.app.plugin.core.functiongraph.graph.FGEdge;
import ghidra.app.plugin.core.functiongraph.graph.FunctionGraph;
import ghidra.app.plugin.core.functiongraph.graph.jung.renderer.FGEdgeRenderer;
import ghidra.app.plugin.core.functiongraph.graph.jung.renderer.FGVertexRenderer;
import ghidra.app.plugin.core.functiongraph.graph.vertex.FGVertex;
import ghidra.app.plugin.core.functiongraph.mvc.FGView;
import ghidra.graph.viewer.*;
import ghidra.util.filechooser.ExtensionFileFilter;

class FGImageSaver {

	private FGView view;

	FGImageSaver(FGView view) {
		this.view = view;
	}

	boolean saveImage(boolean fullGraph) throws IOException {

		File saveFile = getSaveFile();
		if (saveFile == null) {
			return false; // cancelled
		}

		if (fullGraph) {
			saveFullGraphToImage(saveFile);
		}
		else {
			saveGraphViewToImage(saveFile);
		}

		return true;
	}

	private File getSaveFile() {

		GhidraFileChooser chooser = new GhidraFileChooser(view.getViewComponent());
		chooser.setFileSelectionMode(GhidraFileChooserMode.FILES_ONLY);
		chooser.setTitle("Save Image");
		chooser.setApproveButtonToolTipText("Select File");
		chooser.setFileFilter(ExtensionFileFilter.forExtensions("PNG Files", "png"));
		chooser.setLastDirectoryPreference("FunctionGraphSaveImageDir");
		File file = chooser.getSelectedFile();
		if (file == null) {
			return null; // cancelled
		}

		return validateImageFile(file);
	}

	private boolean saveGraphViewToImage(File saveFile) throws IOException {

		GraphComponent<FGVertex, FGEdge, FunctionGraph> gc = view.getGraphComponent();
		boolean wasShowing = gc.isSatelliteShowing();

		try {
			// No need to show the satellite in the picture of the graph
			gc.setSatelliteVisible(false);

			JComponent component = view.getViewComponent();
			Image graphImage = ImageUtils.createImage(component);
			ImageUtils.writeFile(graphImage, saveFile);
		}
		finally {
			gc.setSatelliteVisible(wasShowing);
		}

		return true;
	}

	private boolean saveFullGraphToImage(File saveFile) throws IOException {

		GraphComponent<FGVertex, FGEdge, FunctionGraph> graphComponent =
			view.getGraphComponent();
		GraphViewer<FGVertex, FGEdge> viewer = graphComponent.getPrimaryViewer();
		Rectangle layoutBounds = GraphViewerUtils.getTotalGraphSizeInLayoutSpace(viewer);
		Dimension fullSize = layoutBounds.getSize();

		// add some padding
		int padding = 20;
		fullSize.width += (2 * padding);
		fullSize.height += (2 * padding);

		BufferedImage bi =
			new BufferedImage(fullSize.width, fullSize.height, BufferedImage.TYPE_INT_ARGB);
		Graphics2D g2d = bi.createGraphics();

		GraphPerspectiveInfo<FGVertex, FGEdge> oldPerspective = view.generateGraphPerspective();
		Renderer<FGVertex, FGEdge> graphRenderer = viewer.getRenderer();

		RenderContext<FGVertex, FGEdge> rc = viewer.getRenderContext();
		MultiLayerTransformer mxform = rc.getMultiLayerTransformer();
		MutableTransformer lxform = mxform.getTransformer(Layer.LAYOUT);
		MutableTransformer vxform = mxform.getTransformer(Layer.VIEW);

		// save the current values to restore when we are done
		Vertex<FGVertex, FGEdge> oldVertexRenderer = graphRenderer.getVertexRenderer();
		Edge<FGVertex, FGEdge> oldEdgeRenderer = graphRenderer.getEdgeRenderer();
		double oldltx = lxform.getTranslateX();
		double oldlty = lxform.getTranslateY();

		try {

			FullVertexRenderer fullVertexRenderer = new FullVertexRenderer();
			FullEdgeRenderer fullEdgeRenderer = new FullEdgeRenderer();
			graphRenderer.setVertexRenderer(fullVertexRenderer);
			graphRenderer.setEdgeRenderer(fullEdgeRenderer);

			// move the layout layer to (0,0) and add some padding
			double lx = layoutBounds.x;
			double ly = layoutBounds.y;
			double tx = -(lx) + padding;
			double ty = -(ly) + padding;
			lxform.setTranslate(tx, ty);

			// I don't think the view transform matters if we clear the scaling
			// vxform.setTranslate(tx, ty);
			vxform.setScale(1.0, 1.0, new Point(0, 0));

			g2d.setColor(viewer.getBackground());
			g2d.fillRect(0, 0, fullSize.width, fullSize.height);

			viewer.renderGraph(g2d);

			g2d.dispose();
		}
		finally {

			lxform.setTranslate(oldltx, oldlty);

			graphRenderer.setVertexRenderer(oldVertexRenderer);
			graphRenderer.setEdgeRenderer(oldEdgeRenderer);
			view.setGraphPerspective(oldPerspective);

		}

		ImageUtils.writeFile((Image) bi, saveFile);
		return true;
	}

	private File validateImageFile(File file) {

		String name = file.getName();
		if (!name.endsWith(".png")) {
			File parent = file.getParentFile();
			file = new File(parent, name + ".png");
		}

		if (file.exists()) {
			int choice =
				OptionDialog.showOptionDialogWithCancelAsDefaultButton(view.getViewComponent(),
					"Overwrite?", "File exists.  Overwrite?", "Overwrite");
			if (choice == OptionDialog.CANCEL_OPTION) {
				return null;
			}
		}

		return file;
	}

	private class FullVertexRenderer extends FGVertexRenderer {

		@Override
		protected boolean vertexHit(RenderContext<FGVertex, FGEdge> rc, Shape s) {
			return true;
		}
	}

	private class FullEdgeRenderer extends FGEdgeRenderer {
		@Override
		protected boolean shapeHit(RenderContext<FGVertex, FGEdge> rc, Shape s) {
			return true;
		}
	}

}
